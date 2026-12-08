// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Classifies and inspects CBOR fields carried in the P9 vocabulary. */

private val FRAME_FIELDS = setOf("t", "d", "id", "prev", "x", "sig", "to", "pub")
private val PAYLOAD_FIELDS =
    mapOf(
        "snapshot" to setOf("terms", "quads", "reifies", "annot", "blobs", "meta"),
        "index" to setOf("count", "head", "off", "ti", "dict", "mmr"),
    )

/** The entries of `value` whose key is not a text string named in `fields`. */
fun extensions(value: MapValue, fields: Set<String>): MapValue =
    MapValue(value.entries.filter { (key, _) -> key !is TextValue || key.text !in fields })

/** Returns the P9 frame fields represented by the generic value mapping. */
fun frameValues(frameType: String, envelope: MapValue, payload: Value): List<Pair<String, Value>> {
    val values = ArrayList<Pair<String, Value>>()
    for ((key, value) in envelope.entries) {
        if (key is TextValue && (key.text == "to" || (key.text == "pub" && frameType != "blob"))) {
            values.add(key.text to value)
        }
    }
    val extras = extensions(envelope, FRAME_FIELDS)
    if (extras.entries.isNotEmpty()) values.add("extension" to extras)
    val fields = PAYLOAD_FIELDS[frameType]
    if (fields != null && payload is MapValue) {
        val payloadExtras = extensions(payload, fields)
        if (payloadExtras.entries.isNotEmpty()) values.add("payloadExtension" to payloadExtras)
    }
    return values
}

/** Finds invalid UTF-8 at any depth of a value carried as RDF. */
fun containsInvalidText(value: Value): Boolean {
    val open = ArrayList<Value>()
    open.add(value)
    while (open.isNotEmpty()) {
        when (val item = open.removeAt(open.lastIndex)) {
            is InvalidText -> return true
            is TaggedValue -> open.add(item.value)
            is ListValue -> open.addAll(item.items)
            is MapValue -> for ((key, child) in item.entries) {
                open.add(key)
                open.add(child)
            }
            else -> Unit
        }
    }
    return false
}
