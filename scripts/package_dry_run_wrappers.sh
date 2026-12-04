#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
source "${ROOT}/scripts/wrapper_smoke_matrix.sh"
CAPI="${ROOT}/rust/capi"
OUT="${GTS_PACKAGE_DRY_RUN_OUT:-${ROOT}/dist/package-dry-runs}"
TMP="$(mktemp -d "${ROOT}/.package-dry-run.XXXXXXXXXX")"
CACHE="${TMP}/cache"
ARCHIVE_TMP="${TMP}/archive"
trap 'rm -rf "${TMP}"' EXIT
cd "${ROOT}"

case "${OUT}" in
  "${ROOT}/dist"/*)
    OUT_REL="${OUT#"${ROOT}/"}"
    ;;
  *)
    echo "GTS_PACKAGE_DRY_RUN_OUT must be inside ${ROOT}/dist for Docker-backed dry-runs" >&2
    exit 1
    ;;
esac

DOTNET_SDK_IMAGE="${DOTNET_SDK_IMAGE:-mcr.microsoft.com/dotnet/sdk:8.0@sha256:d80fdd84f7e18eea12f8e45c52914f1353395009c95c41197178ea19944e6d48}"
COMPOSER_IMAGE="${COMPOSER_IMAGE:-composer@sha256:7725eb4545c438629ae8bde3ef0bb9a5038ef566126ad878442a69007242d267}"
PHP_FFI_IMAGE="${PHP_FFI_IMAGE:-gmeow-gts-php-ffi-smoke:8.4}"
LUAJIT_IMAGE="${LUAJIT_IMAGE:-gmeow-gts-luajit-package-dry-run:2.1}"
SWIFT_IMAGE="${SWIFT_IMAGE:-swift@sha256:4e50a9e711e8682a8c42bacfeed204568adfd6985a63b3789a165f28d296a28a}"
RUBY_IMAGE="${RUBY_IMAGE:-gmeow-gts-ruby-package-dry-run:3.4}"
R_IMAGE="${R_IMAGE:-gmeow-gts-r-package-dry-run:4.5.1}"
JULIA_IMAGE="${JULIA_IMAGE:-gmeow-gts-julia-package-dry-run:1.12.2}"

log() {
  printf '\n==> %s\n' "$*"
}

target_directory() {
  cargo metadata --locked --manifest-path "${CAPI}/Cargo.toml" --no-deps --format-version 1 \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['target_directory'])"
}

cargo_package_version() {
  cargo metadata --locked --manifest-path "$1" --no-deps --format-version 1 \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['packages'][0]['version'])"
}

core_crate_is_published() {
  local version="$1"
  local cargo_info="${TMP}/cargo-info-gmeow-gts.txt"
  if cargo info "gmeow-gts@${version}" > "${cargo_info}" 2>&1; then
    return 0
  fi
  if grep -Eq "could not find .+gmeow-gts@${version}" "${cargo_info}"; then
    return 1
  fi
  cat "${cargo_info}" >&2
  exit 1
}

container_path() {
  case "$1" in
    "${ROOT}"/*)
      printf '/workspace/%s' "${1#"${ROOT}/"}"
      ;;
    "${ROOT}")
      printf '/workspace'
      ;;
    *)
      printf '%s' "$1"
      ;;
  esac
}

require_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "docker is required for package dry-run fallbacks on this host" >&2
    exit 1
  fi
}

docker_run() {
  local image="$1"
  shift
  require_docker
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp/gts-package-home \
    -e DOTNET_CLI_HOME="$(container_path "${CACHE}/dotnet-cli")" \
    -e NUGET_HTTP_CACHE_PATH="$(container_path "${CACHE}/nuget-http-cache")" \
    -e NUGET_PACKAGES="$(container_path "${CACHE}/nuget-packages")" \
    -e NUGET_SCRATCH="$(container_path "${CACHE}/nuget-scratch")" \
    -e XDG_DATA_HOME="$(container_path "${CACHE}/xdg-data")" \
    -e GEM_HOME=/tmp/gts-gems \
    -e GEM_PATH=/tmp/gts-gems:/usr/local/bundle \
    -e GTS_WORKSPACE=/workspace \
    -e GTS_PACKAGE_DRY_RUN_OUT="$(container_path "${OUT}")" \
    -e GTS_LIBGTS="${LIB_PATH_CONTAINER}" \
    -e GTS_CAPI_TARGET="${CAPI_TARGET_CONTAINER}" \
    -e GTS_LIB_DIR="${CAPI_TARGET_CONTAINER}" \
    -e GTS_WRAPPER_CLEAN_VECTOR="$(container_path "${GTS_WRAPPER_CLEAN_VECTOR}")" \
    -e GTS_WRAPPER_DAMAGED_VECTOR="$(container_path "${GTS_WRAPPER_DAMAGED_VECTOR}")" \
    -e GTS_WRAPPER_EMPTY_VECTOR="$(container_path "${GTS_WRAPPER_EMPTY_VECTOR}")" \
    -e GTS_WRAPPER_BAD_NQUADS="${GTS_WRAPPER_BAD_NQUADS}" \
    -e LD_LIBRARY_PATH="${CAPI_TARGET_CONTAINER}" \
    -e DYLD_LIBRARY_PATH="${CAPI_TARGET_CONTAINER}" \
    -e LIBRARY_PATH="${CAPI_TARGET_CONTAINER}" \
    -v "${ROOT}:/workspace" \
    -w /workspace \
    "${image}" \
    "$@"
}

docker_build() {
  local image="$1"
  local context="$2"
  require_docker
  docker build -t "${image}" "${context}"
}

run_dotnet() {
  if [ "${GTS_PACKAGE_DRY_RUN_USE_LOCAL_DOTNET:-0}" = "1" ]; then
    if ! command -v dotnet >/dev/null 2>&1; then
      echo "GTS_PACKAGE_DRY_RUN_USE_LOCAL_DOTNET=1 requires dotnet on PATH" >&2
      exit 1
    fi
    DOTNET_CLI_HOME="${CACHE}/dotnet-cli" \
      NUGET_HTTP_CACHE_PATH="${CACHE}/nuget-http-cache" \
      NUGET_PACKAGES="${CACHE}/nuget-packages" \
      NUGET_SCRATCH="${CACHE}/nuget-scratch" \
      XDG_DATA_HOME="${CACHE}/xdg-data" \
      LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
      dotnet "$@"
  else
    docker_run "${DOTNET_SDK_IMAGE}" dotnet "$@"
  fi
}

run_composer() {
  if command -v composer >/dev/null 2>&1; then
    COMPOSER_HOME="${TMP}/composer" composer "$@"
  else
    docker_run "${COMPOSER_IMAGE}" composer "$@"
  fi
}

has_php_ffi() {
  command -v php >/dev/null 2>&1 && php -m 2>/dev/null | grep -Eq '^FFI$'
}

run_php() {
  if has_php_ffi; then
    php "$@"
  else
    docker_build "${PHP_FFI_IMAGE}" php
    docker_run "${PHP_FFI_IMAGE}" php "$@"
  fi
}

run_swift_shell() {
  local command="$1"
  if command -v swift >/dev/null 2>&1; then
    GTS_WORKSPACE="${ROOT}" \
      GTS_PACKAGE_DRY_RUN_OUT="${OUT}" \
      GTS_CAPI_TARGET="${CAPI_TARGET}" \
    LIBRARY_PATH="${CAPI_TARGET}${LIBRARY_PATH:+:${LIBRARY_PATH}}" \
      LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
      bash -lc "${command}"
  else
    docker_run "${SWIFT_IMAGE}" bash -lc "${command}"
  fi
}

run_lua_shell() {
  local command="$1"
  if command -v luarocks >/dev/null 2>&1 && command -v luajit >/dev/null 2>&1; then
    GTS_WORKSPACE="${ROOT}" \
      GTS_PACKAGE_DRY_RUN_OUT="${OUT}" \
      GTS_LIBGTS="${LIB_PATH}" \
      GTS_CAPI_TARGET="${CAPI_TARGET}" \
      LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
      bash -lc "${command}"
  else
    docker_build "${LUAJIT_IMAGE}" lua
    docker_run "${LUAJIT_IMAGE}" bash -lc "${command}"
  fi
}

run_ruby_shell() {
  local command="$1"
  if command -v ruby >/dev/null 2>&1 && ruby -rffi -e 'exit 0' >/dev/null 2>&1; then
    local gem_home="${TMP}/ruby-gems"
    local gem_path
    mkdir -p "${gem_home}"
    gem_path="$(GEM_HOME="${gem_home}" ruby -e 'puts Gem.path.join(":")')"
    GEM_HOME="${gem_home}" \
      GEM_PATH="${gem_path}" \
      GTS_WORKSPACE="${ROOT}" \
      GTS_PACKAGE_DRY_RUN_OUT="${OUT}" \
      GTS_LIBGTS="${LIB_PATH}" \
      GTS_CAPI_TARGET="${CAPI_TARGET}" \
      LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
      bash -lc "${command}"
  else
    docker_build "${RUBY_IMAGE}" ruby
    docker_run "${RUBY_IMAGE}" bash -lc "${command}"
  fi
}

run_r_shell() {
  local command="$1"
  if command -v R >/dev/null 2>&1 && command -v Rscript >/dev/null 2>&1; then
    GTS_WORKSPACE="${ROOT}" \
      GTS_PACKAGE_DRY_RUN_OUT="${OUT}" \
      GTS_CAPI_TARGET="${CAPI_TARGET}" \
      GTS_LIB_DIR="${CAPI_TARGET}" \
      LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
      bash -lc "${command}"
  else
    docker_build "${R_IMAGE}" r
    docker_run "${R_IMAGE}" bash -lc "${command}"
  fi
}

run_julia_shell() {
  local command="$1"
  if command -v julia >/dev/null 2>&1; then
    GTS_WORKSPACE="${ROOT}" \
      GTS_PACKAGE_DRY_RUN_OUT="${OUT}" \
      GTS_LIBGTS="${LIB_PATH}" \
      GTS_CAPI_TARGET="${CAPI_TARGET}" \
      LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
      julia -e "${command}"
  else
    docker_build "${JULIA_IMAGE}" julia
    docker_run "${JULIA_IMAGE}" julia -e "${command}"
  fi
}

case "$(uname -s)" in
  Darwin*) LIB_NAME="libgts.dylib" ;;
  MINGW* | MSYS* | CYGWIN*) LIB_NAME="gts.dll" ;;
  *) LIB_NAME="libgts.so" ;;
esac

rm -rf "${OUT}"
mkdir -p \
  "${ARCHIVE_TMP}" \
  "${CACHE}" \
  "${OUT}/capi" \
  "${OUT}/cpp" \
  "${OUT}/dotnet" \
  "${OUT}/lua" \
  "${OUT}/native" \
  "${OUT}/php" \
  "${OUT}/r" \
  "${OUT}/ruby" \
  "${OUT}/rust" \
  "${OUT}/swift"

log "Build shared C ABI library"
cargo build --locked --manifest-path "${CAPI}/Cargo.toml"
CAPI_TARGET="$(target_directory)/debug"
LIB_PATH="${CAPI_TARGET}/${LIB_NAME}"
CAPI_TARGET_CONTAINER="$(container_path "${CAPI_TARGET}")"
LIB_PATH_CONTAINER="$(container_path "${LIB_PATH}")"
if [ ! -f "${LIB_PATH}" ]; then
  echo "expected C ABI library was not built: ${LIB_PATH}" >&2
  exit 1
fi

export GTS_LIBGTS="${LIB_PATH}"
export GTS_LIB_DIR="${CAPI_TARGET}"
export LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}"
export LIBRARY_PATH="${CAPI_TARGET}${LIBRARY_PATH:+:${LIBRARY_PATH}}"

log "Rust C ABI cargo package list"
CORE_VERSION="$(cargo_package_version rust/Cargo.toml)"
CAPI_VERSION="$(cargo_package_version rust/capi/Cargo.toml)"
if core_crate_is_published "${CORE_VERSION}"; then
  CORE_CRATE_PUBLISHED=1
else
  CORE_CRATE_PUBLISHED=0
fi

if [ "${CORE_CRATE_PUBLISHED}" = "1" ]; then
  cargo package --manifest-path rust/capi/Cargo.toml --locked --list \
    > "${OUT}/rust/cargo-package-list.txt"
else
  printf '%s\n' \
    "cargo package --list skipped: rust/capi depends on gmeow-gts ${CORE_VERSION}, which is not published yet; paired release order publishes rust-v${CORE_VERSION} before capi-v${CAPI_VERSION}." \
    > "${OUT}/rust/cargo-package-list.txt"
fi
if grep -Eq '^publish = false$' rust/capi/Cargo.toml; then
  printf '%s\n' "cargo publish --dry-run skipped: rust/capi/Cargo.toml has publish = false" \
    > "${OUT}/rust/publish-dry-run.txt"
elif [ "${CORE_CRATE_PUBLISHED}" = "0" ]; then
  printf '%s\n' \
    "cargo publish --dry-run skipped: rust/capi depends on gmeow-gts ${CORE_VERSION}, which is not published yet; paired release order publishes rust-v${CORE_VERSION} before capi-v${CAPI_VERSION}." \
    > "${OUT}/rust/publish-dry-run.txt"
else
  cargo publish --manifest-path rust/capi/Cargo.toml --locked --dry-run
fi

log "C ABI release archive and installed C++ consumer"
archive="$(bash rust/capi/scripts/package.sh)"
bash rust/capi/scripts/verify-archive.sh "${archive}"
cp "${archive}" "${archive}.sha256" "${OUT}/capi/"
tar -C "${ARCHIVE_TMP}" -xzf "${archive}"
rm -rf "${archive%.tar.gz}" "${archive}" "${archive}.sha256"
archive_prefix="$(find "${ARCHIVE_TMP}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
if [ -z "${archive_prefix}" ]; then
  echo "archive did not contain a top-level directory" >&2
  exit 1
fi
pkg_cflags=()
pkg_libs=()
PKG_CONFIG_PATH="${archive_prefix}/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
export PKG_CONFIG_PATH
read -r -a pkg_cflags <<< "$(pkg-config --cflags gts)"
read -r -a pkg_libs <<< "$(pkg-config --libs gts)"
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror \
  "${pkg_cflags[@]}" \
  cpp/examples/smoke.cpp \
  "${pkg_libs[@]}" \
  "-Wl,-rpath,${archive_prefix}/lib" \
  -o "${OUT}/cpp/gts-cpp-archive-smoke"
"${OUT}/cpp/gts-cpp-archive-smoke" \
  "${GTS_WRAPPER_CLEAN_VECTOR}" \
  "${GTS_WRAPPER_DAMAGED_VECTOR}" \
  "${GTS_WRAPPER_EMPTY_VECTOR}"

log "Conan and vcpkg native package-manager dry-runs"
GTS_NATIVE_PACKAGE_DRY_RUN_OUT="${OUT}/native" \
  bash scripts/package_dry_run_native_managers.sh

log ".NET pack and local NuGet consumer"
run_dotnet pack dotnet/Gmeow.Gts/Gmeow.Gts.csproj -c Release -o "${OUT_REL}/dotnet"
rm -rf "${OUT}/dotnet-consumer"
run_dotnet new console --force -n GtsPackageConsumer -o "${OUT_REL}/dotnet-consumer"
cat > "${OUT}/dotnet-consumer/Program.cs" <<'EOF'
using Gmeow.Gts;

static void ExpectContains(string label, string haystack, string needle)
{
    if (!haystack.Contains(needle, StringComparison.Ordinal))
    {
        throw new InvalidOperationException($"{label} did not contain {needle}");
    }
}

if (args.Length != 0 && args.Length != 3)
{
    throw new InvalidOperationException("expected no arguments or clean, damaged, and empty fixture paths");
}
string cleanVector = args.Length == 3 ? args[0] : Environment.GetEnvironmentVariable("GTS_WRAPPER_CLEAN_VECTOR") ?? "";
string damagedVector = args.Length == 3 ? args[1] : Environment.GetEnvironmentVariable("GTS_WRAPPER_DAMAGED_VECTOR") ?? "";
string emptyVector = args.Length == 3 ? args[2] : Environment.GetEnvironmentVariable("GTS_WRAPPER_EMPTY_VECTOR") ?? "";
if (cleanVector.Length == 0 || damagedVector.Length == 0 || emptyVector.Length == 0)
{
    throw new InvalidOperationException("missing wrapper smoke fixture paths");
}
if (Gts.AbiVersion == 0)
{
    throw new InvalidOperationException("ABI version was zero.");
}
if (string.IsNullOrEmpty(Gts.Version))
{
    throw new InvalidOperationException("GTS version was empty.");
}
ExpectContains("dotnet package build metadata", Gts.BuildMetadataJson(), "\"schema\":\"gts-capi-build-v1\"");
ExpectContains("dotnet package clean-read", Gts.ReadJson(File.ReadAllBytes(cleanVector)), "\"clean\":true");
ExpectContains("dotnet package damaged-diagnostic-read", Gts.ReadJson(File.ReadAllBytes(damagedVector)), "\"code\":\"DamagedFrame\"");
ExpectContains("dotnet package empty-malformed-refusal", Gts.ReadJson(File.ReadAllBytes(emptyVector)), "\"code\":\"EmptyFile\"");
Console.WriteLine("dotnet package smoke ok");
EOF
run_dotnet add "${OUT_REL}/dotnet-consumer/GtsPackageConsumer.csproj" package Gmeow.Gts \
  --source "${OUT_REL}/dotnet"
run_dotnet run --no-restore --project "${OUT_REL}/dotnet-consumer/GtsPackageConsumer.csproj"

log "PHP Composer validation"
run_composer validate --strict php/composer.json
printf '%s\n' "composer validate --strict php/composer.json" > "${OUT}/php/composer-validate.txt"

log "PHP Packagist package-root validation"
php_package_root="${OUT}/php/packagist-root"
php_consumer="${OUT}/php/consumer"
bash scripts/package_php_packagist_root.sh "${php_package_root}" > "${OUT}/php/packagist-root-files.txt"
run_composer validate --strict "${OUT_REL}/php/packagist-root/composer.json"
rm -rf "${php_consumer}"
mkdir -p "${php_consumer}"
cat > "${php_consumer}/composer.json" <<'EOF'
{
  "name": "gmeow-gts/php-packagist-dry-run",
  "description": "Local Composer consumer for the gmeow-gts PHP package dry-run.",
  "type": "project",
  "minimum-stability": "dev",
  "prefer-stable": true,
  "repositories": [
    {
      "type": "path",
      "url": "../packagist-root",
      "options": {
        "symlink": false
      }
    }
  ],
  "require": {
    "blackcatinformatics/gmeow-gts": "*"
  }
}
EOF
# The pinned Composer image used on hosts without Composer does not enable ext-ffi.
# The runtime check immediately below runs in the FFI-enabled PHP smoke image.
run_composer --working-dir "${OUT_REL}/php/consumer" install --no-interaction --no-progress --ignore-platform-req=ext-ffi
cat > "${php_consumer}/smoke.php" <<'EOF'
<?php
declare(strict_types=1);

use Gmeow\Gts\Gts;

require __DIR__ . '/vendor/autoload.php';

if ($argc !== 1 && $argc !== 4) {
    fwrite(STDERR, "usage: php -d ffi.enable=1 smoke.php [clean.gts damaged.gts empty.gts]\n");
    exit(2);
}

$gts = Gts::load();
if ($gts->abiVersion() !== 1) {
    throw new RuntimeException(sprintf('Unexpected ABI version: %d', $gts->abiVersion()));
}
if ($gts->version() === '') {
    throw new RuntimeException('Empty library version.');
}

$clean = $argc === 4 ? $argv[1] : (getenv('GTS_WRAPPER_CLEAN_VECTOR') ?: '');
$damaged = $argc === 4 ? $argv[2] : (getenv('GTS_WRAPPER_DAMAGED_VECTOR') ?: '');
$empty = $argc === 4 ? $argv[3] : (getenv('GTS_WRAPPER_EMPTY_VECTOR') ?: '');
if ($clean === '' || $damaged === '' || $empty === '') {
    throw new RuntimeException('Missing wrapper smoke fixture paths.');
}

$input = file_get_contents($clean);
if ($input === false) {
    throw new RuntimeException(sprintf('Unable to read vector: %s', $clean));
}

function expectContains(string $label, string $haystack, string $needle): void
{
    if (!str_contains($haystack, $needle)) {
        throw new RuntimeException(sprintf('%s did not contain %s.', $label, $needle));
    }
}

expectContains('php package build metadata', $gts->buildMetadataJson(), '"schema":"gts-capi-build-v1"');
expectContains('php package clean-read', $gts->readJson($input), '"clean":true');
expectContains('php package damaged-diagnostic-read', $gts->readJson((string) file_get_contents($damaged)), '"code":"DamagedFrame"');
expectContains('php package empty-malformed-refusal', $gts->readJson((string) file_get_contents($empty)), '"code":"EmptyFile"');
EOF
run_php -d ffi.enable=1 "${OUT_REL}/php/consumer/smoke.php"
printf '%s\n' \
  "bash scripts/package_php_packagist_root.sh ${php_package_root}" \
  "composer validate --strict ${OUT_REL}/php/packagist-root/composer.json" \
  "composer --working-dir ${OUT_REL}/php/consumer install --no-interaction --no-progress --ignore-platform-req=ext-ffi" \
  "php -d ffi.enable=1 ${OUT_REL}/php/consumer/smoke.php" \
  > "${OUT}/php/packagist-consumer.txt"

log "LuaRocks lint, make, pack, and installed-rock smoke"
# shellcheck disable=SC2016 # expanded inside the local/container shell.
run_lua_shell 'set -euo pipefail
mkdir -p "${GTS_PACKAGE_DRY_RUN_OUT}/lua"
lua_tree="${GTS_PACKAGE_DRY_RUN_OUT}/lua/tree"
lua_tree_dev="${GTS_PACKAGE_DRY_RUN_OUT}/lua/tree-dev"
rm -rf "${lua_tree}" "${lua_tree_dev}"
cd "${GTS_WORKSPACE}/lua"
luarocks lint gmeow-gts-dev-1.rockspec
luarocks make gmeow-gts-dev-1.rockspec --tree "${lua_tree_dev}"
cd "${GTS_WORKSPACE}"
# Discover the versioned rockspec instead of hardcoding it: LuaRocks carries the
# version in the FILENAME, so pinning it here means every release bump breaks
# this dry run until someone remembers to edit this script too. It went stale at
# 0.9.4 exactly that way.
rockspec="$(ls lua/gmeow-gts-[0-9]*-[0-9]*.rockspec | head -1)"
rock_version="$(basename "${rockspec}" .rockspec | sed "s/^gmeow-gts-//")"
luarocks lint "${rockspec}"
luarocks make "${rockspec}" --tree "${lua_tree}"
rm -f "gmeow-gts-${rock_version}.all.rock"
luarocks --tree "${lua_tree}" pack gmeow-gts "${rock_version}"
cp ./*.rock "${GTS_PACKAGE_DRY_RUN_OUT}/lua/"
eval "$(luarocks --tree "${lua_tree}" path --bin)"
luajit lua/tests/smoke.lua "${GTS_WRAPPER_CLEAN_VECTOR}" "${GTS_WRAPPER_DAMAGED_VECTOR}" "${GTS_WRAPPER_EMPTY_VECTOR}"
rm -f "gmeow-gts-${rock_version}.all.rock"
rm -rf "${lua_tree}" "${lua_tree_dev}"'
for archive in "${OUT}/lua/"*.rock; do
  python3 "${ROOT}/scripts/check_licenses.py" --recipient-archive "${archive}"
done

log "Swift package dump and smoke executable"
# shellcheck disable=SC2016 # expanded inside the local/container shell.
run_swift_shell 'set -euo pipefail
swift_out="${GTS_PACKAGE_DRY_RUN_OUT}/swift"
swift_scratch="${swift_out}/scratch"
mkdir -p "${swift_out}"
rm -rf "${swift_scratch}"
swift package dump-package --package-path "${GTS_WORKSPACE}" > "${swift_out}/package-root.json"
swift package dump-package --package-path "${GTS_WORKSPACE}/swift" > "${swift_out}/package-subdir.json"
swift run \
  --package-path "${GTS_WORKSPACE}" \
  --scratch-path "${swift_scratch}" \
  -Xlinker "-L${GTS_CAPI_TARGET}" \
  -Xlinker -rpath \
  -Xlinker "${GTS_CAPI_TARGET}" \
  GmeowGTSSmoke \
  "${GTS_WRAPPER_CLEAN_VECTOR}" \
  "${GTS_WRAPPER_DAMAGED_VECTOR}" \
  "${GTS_WRAPPER_EMPTY_VECTOR}"
rm -rf "${swift_scratch}"'

log "Ruby gem build, install, and installed-gem load"
# shellcheck disable=SC2016 # expanded inside the local/container shell.
run_ruby_shell 'set -euo pipefail
mkdir -p "${GTS_PACKAGE_DRY_RUN_OUT}/ruby"
cd "${GTS_WORKSPACE}/ruby"
gem build gmeow-gts.gemspec --output "${GTS_PACKAGE_DRY_RUN_OUT}/ruby/gmeow-gts.gem" >/dev/null
gem install --local "${GTS_PACKAGE_DRY_RUN_OUT}/ruby/gmeow-gts.gem" --no-document
cd "${GTS_WORKSPACE}"
GTS_RUBY_SMOKE_INSTALLED=1 ruby ruby/tests/smoke.rb \
  "${GTS_WRAPPER_CLEAN_VECTOR}" \
  "${GTS_WRAPPER_DAMAGED_VECTOR}" \
  "${GTS_WRAPPER_EMPTY_VECTOR}"'

log "R CMD build and check"
# shellcheck disable=SC2016 # expanded inside the local/container shell.
run_r_shell 'set -euo pipefail
rm -rf /tmp/gmeowgts-r-lib /tmp/gmeowgts-r-package "${GTS_PACKAGE_DRY_RUN_OUT}/r"
mkdir -p /tmp/gmeowgts-r-lib "${GTS_PACKAGE_DRY_RUN_OUT}/r"
cp -R "${GTS_WORKSPACE}/r" /tmp/gmeowgts-r-package
GTS_LIB_DIR="${GTS_CAPI_TARGET}" R CMD INSTALL --library=/tmp/gmeowgts-r-lib /tmp/gmeowgts-r-package
cd "${GTS_PACKAGE_DRY_RUN_OUT}/r"
GTS_LIB_DIR="${GTS_CAPI_TARGET}" R CMD build /tmp/gmeowgts-r-package
GTS_LIB_DIR="${GTS_CAPI_TARGET}" R CMD check --no-manual --library=/tmp/gmeowgts-r-lib gmeowgts_*.tar.gz
R_LIBS_USER=/tmp/gmeowgts-r-lib Rscript "${GTS_WORKSPACE}/r/tests/smoke.R" \
  "${GTS_WRAPPER_CLEAN_VECTOR}" \
  "${GTS_WRAPPER_DAMAGED_VECTOR}" \
  "${GTS_WRAPPER_EMPTY_VECTOR}"'

log "Julia package instantiate and test"
run_julia_shell 'using Pkg; pkg = "/tmp/gmeowgts-julia-package"; rm(pkg; recursive=true, force=true); cp(joinpath(ENV["GTS_WORKSPACE"], "julia"), pkg); ENV["GTS_LIBGTS"] = get(ENV, "GTS_LIBGTS", ""); ENV["LD_LIBRARY_PATH"] = ENV["GTS_CAPI_TARGET"]; Pkg.activate(pkg); Pkg.instantiate(); Pkg.test()'

log "Package dry-runs completed"
find "${OUT}" -maxdepth 2 -type f | sort
