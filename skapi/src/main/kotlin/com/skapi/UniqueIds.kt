package com.skapi

/**
 * The unique_id -> record_id cache, per scope ("service/owner").
 *
 * It used to gain an entry for every record with a unique_id and lose none, and dropping the ids a
 * record had before meant walking all of it, for every record posted or deleted: a program that
 * posts for days became slower with every record. Now an index by record_id finds a record's ids at
 * once, and the cache takes a small part of the memory that is free, dropping the ids it cached
 * longest ago when it has grown past that. Dropping one is always safe: an id that is not cached
 * goes to the backend to resolve. Mirrors skapi-js src/utils/unique_ids.ts.
 */
internal class UniqueIdCache(private val availableMemory: () -> Long = ::availableHeap) {
    private class Scope {
        val ids = LinkedHashMap<String, String>()
        val ofRecord = HashMap<String, MutableSet<String>>()
        var bytes = 0L
    }

    /** The scope written last comes last. */
    private val scopes = LinkedHashMap<String, Scope>()
    private var total = 0L
    private var writes = 0
    private var budget = -1L

    @Synchronized
    fun get(scope: String, uniqueId: String): String? = scopes[scope]?.ids?.get(uniqueId)

    @Synchronized
    fun set(scope: String, uniqueId: String, recordId: String) {
        // Taken out first: an id written again is the newest, and goes last when memory is short.
        remove(scope, uniqueId)
        val s = scopes.remove(scope) ?: Scope()
        scopes[scope] = s
        s.ids[uniqueId] = recordId
        s.ofRecord.getOrPut(recordId) { HashSet(2) }.add(uniqueId)
        s.bytes += size(uniqueId, recordId)
        total += size(uniqueId, recordId)
        writes++
        if (budget < 0 || writes >= WRITES_PER_CHECK) {
            writes = 0
            budget = maxOf(LEAST_BUDGET, availableMemory() / MEMORY_PART)
        }
        if (total > budget) shrink(budget / 4 * 3)
    }

    @Synchronized
    fun remove(scope: String, uniqueId: String) {
        val s = scopes[scope] ?: return
        val recordId = s.ids.remove(uniqueId) ?: return
        s.ofRecord[recordId]?.let {
            it.remove(uniqueId)
            if (it.isEmpty()) s.ofRecord.remove(recordId)
        }
        s.bytes -= size(uniqueId, recordId)
        total -= size(uniqueId, recordId)
    }

    /** Drops every unique_id that points at one of these records (renamed or deleted). */
    @Synchronized
    fun forgetRecords(scope: String, recordIds: Collection<String>) {
        val s = scopes[scope] ?: return
        for (recordId in recordIds) for (uniqueId in s.ofRecord[recordId]?.toList() ?: continue) remove(scope, uniqueId)
    }

    @Synchronized
    fun clear() {
        scopes.clear()
        total = 0
    }

    @Synchronized
    fun size(): Int = scopes.values.sumOf { it.ids.size }

    /** Drops the oldest ids, whole scopes first. */
    private fun shrink(most: Long) {
        val names = scopes.keys.toList()
        for (name in names.dropLast(1)) {
            if (total <= most) return
            total -= scopes.remove(name)!!.bytes
        }
        val last = names.last()
        val old = ArrayList<String>()
        var left = total
        for ((uniqueId, recordId) in scopes[last]!!.ids) {
            if (left <= most) break
            old.add(uniqueId)
            left -= size(uniqueId, recordId)
        }
        for (uniqueId in old) remove(last, uniqueId)
    }

    private fun size(uniqueId: String, recordId: String): Long = ENTRY_BYTES + 2L * (uniqueId.length + recordId.length)

    private companion object {
        /** One hundredth of the free memory. */
        const val MEMORY_PART = 100L
        const val LEAST_BUDGET = 256L * 1024

        /** The free memory is looked at again after this many new ids. */
        const val WRITES_PER_CHECK = 1000

        /** The map entries, the set and the string headers of one id, beside its letters. */
        const val ENTRY_BYTES = 300L
    }
}

/** An estimate of the memory this program can still take, in bytes: what is left up to the heap's limit. */
internal fun availableHeap(): Long {
    val r = Runtime.getRuntime()
    return maxOf(0L, r.maxMemory() - (r.totalMemory() - r.freeMemory()))
}
