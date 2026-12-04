// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Union resolved graph lines and sum annotations (P3 section 5.1). */

/** The union of the resolved lines, whether a row was held back, and whether an annotation count passed `UINT_MAX`. */
data class LineResult(val lines: Set<Row>, val heldRows: Boolean, val widthRefused: Boolean)

private data class AnnotationKey(val reifier: Int, val predicate: Int, val obj: Int, val graph: Int?)

/** Accumulates the lines of folded frames resolved in one term pool. */
class LineFold {
    private val lines = LinkedHashSet<Row>()
    private val empty = LinkedHashSet<Int>()
    private val named = HashSet<Int>()
    private val annotations = LinkedHashMap<AnnotationKey, ULong>()
    private var widthRefused = false
    private var heldRows = false

    /** Folds resolved rows and remembers any held row from their frame. */
    fun add(result: RowResolution) {
        heldRows = heldRows || RowFinding.OPAQUE_TERM in result.findings
        for (row in result.rows) {
            if (row is EmptyGraphRow) {
                empty.add(row.graph)
                continue
            }
            val graph =
                when (row) {
                    is QuadRow -> row.graph
                    is ReifierBindingRow -> row.graph
                    is AnnotationRow -> row.graph
                    is EmptyGraphRow -> null
                }
            if (graph != null) named.add(graph)
            if (row is AnnotationRow) {
                val key = AnnotationKey(row.reifier, row.predicate, row.obj, row.graph)
                val sum = (annotations[key] ?: 0uL) + row.count
                val overflow = sum < row.count
                widthRefused = widthRefused || overflow
                annotations[key] = if (overflow) UINT_MAX else sum
            } else {
                lines.add(row)
            }
        }
    }

    fun result(): LineResult {
        val union = LinkedHashSet<Row>(lines)
        for (graph in empty) if (graph !in named) union.add(EmptyGraphRow(graph))
        for ((key, count) in annotations) union.add(AnnotationRow(count, key.reifier, key.predicate, key.obj, key.graph))
        return LineResult(union, heldRows, widthRefused)
    }
}
