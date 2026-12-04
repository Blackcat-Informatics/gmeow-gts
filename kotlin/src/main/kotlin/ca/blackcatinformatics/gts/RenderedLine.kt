// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

/** N-Quads text in wire order. Each occurrence of a quoted triple can share its rendered subtree. */
internal sealed interface RenderedLine {
    class Text(val value: String) : RenderedLine
    class Group(val children: List<RenderedLine>) : RenderedLine
}

private class TextCursor(root: RenderedLine) {
    private val pending = ArrayDeque<RenderedLine>().apply { add(root) }
    val next: RenderedLine? get() = pending.lastOrNull()
    var offset = 0

    fun remove() {
        pending.removeLast()
        offset = 0
    }

    fun expand(group: RenderedLine.Group) {
        remove()
        for (index in group.children.indices.reversed()) pending.addLast(group.children[index])
    }

    fun advance(count: Int, value: String) {
        offset += count
        if (offset == value.length) remove()
    }
}

/** Orders complete lines by JVM UTF-16 units, skipping shared subtrees at matching offsets. */
internal fun compareLines(left: RenderedLine, right: RenderedLine): Int {
    val a = TextCursor(left)
    val b = TextCursor(right)
    while (true) {
        val x = a.next
        val y = b.next
        if (x == null && y == null) return 0
        if (x === y && a.offset == b.offset) {
            a.remove()
            b.remove()
        } else if (x is RenderedLine.Group || y is RenderedLine.Group) {
            if (x is RenderedLine.Group) a.expand(x)
            if (y is RenderedLine.Group) b.expand(y)
        } else {
            val s = (x as? RenderedLine.Text)?.value
            val t = (y as? RenderedLine.Text)?.value
            if (s == null && t?.isNotEmpty() == true) return -1
            if (t == null && s?.isNotEmpty() == true) return 1
            val count = minOf((s?.length ?: 0) - a.offset, (t?.length ?: 0) - b.offset)
            if (s != null && t != null && (s !== t || a.offset != b.offset)) {
                for (i in 0 until count) {
                    val order = s[a.offset + i].compareTo(t[b.offset + i])
                    if (order != 0) return order
                }
            }
            if (s != null) a.advance(count, s)
            if (t != null) b.advance(count, t)
        }
    }
}

internal fun RenderedLine.textPieces(emit: (String) -> Unit) {
    val cursor = TextCursor(this)
    while (true) {
        when (val node = cursor.next) {
            null -> return
            is RenderedLine.Group -> cursor.expand(node)
            is RenderedLine.Text -> {
                emit(node.value)
                cursor.remove()
            }
        }
    }
}
