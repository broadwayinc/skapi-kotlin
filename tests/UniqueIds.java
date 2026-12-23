import com.skapi.UniqueIdCache;
import com.skapi.UniqueIdsKt;
import java.util.*;

/** The unique_id to record_id cache: the answers of the walk it replaces, at any size, within a part of the free memory. No network. */
public class UniqueIds {
    static void check(boolean ok, String what) {
        System.out.println((ok ? "ok   " : "FAIL ") + what);
        if (!ok) System.exit(1);
    }

    public static void main(String[] a) {
        Random rnd = new Random(7);
        UniqueIdCache c = new UniqueIdCache(() -> 1L << 40);
        Map<String, Map<String, String>> old = new HashMap<>();
        boolean same = true;
        for (int i = 0; i < 60000; i++) {
            String scope = "s" + rnd.nextInt(3), uid = "u" + rnd.nextInt(40), rid = "r" + rnd.nextInt(25);
            int what = rnd.nextInt(10);
            Map<String, String> known = old.computeIfAbsent(scope, k -> new HashMap<>());
            if (what < 5) { c.set(scope, uid, rid); known.put(uid, rid); }
            else if (what < 8) { Set<String> rids = new HashSet<>(Arrays.asList(rid, "r" + rnd.nextInt(25))); c.forgetRecords(scope, rids); known.values().removeAll(rids); }
            else { c.remove(scope, uid); known.remove(uid); }
            same &= Objects.equals(c.get(scope, uid), known.get(uid));
        }
        int n = 0;
        for (Map<String, String> m : old.values()) n += m.size();
        check(same && c.size() == n, "answers of the walk it replaces");

        UniqueIdCache big = new UniqueIdCache(() -> 1L << 40);
        for (int i = 0; i < 200000; i++) big.set("s", "src::folder/file " + i, "record" + i);
        long t = System.nanoTime();
        for (int i = 0; i < 100; i++) { big.forgetRecords("s", Collections.singletonList("new" + i)); big.set("s", "n" + i, "new" + i); }
        check(System.nanoTime() - t < 100_000_000L, "100 records take no longer with 200,000 ids cached");

        UniqueIdCache small = new UniqueIdCache(() -> 100L << 20);
        small.set("old", "a", "r");
        for (int i = 0; i < 50000; i++) small.set("s", "src::folder/file " + i, "record" + i);
        check(small.size() > 1000 && small.size() < 4000, "stays within its part of the free memory: " + small.size());
        check(small.get("old", "a") == null && small.get("s", "src::folder/file 0") == null && "record49999".equals(small.get("s", "src::folder/file 49999")), "the oldest go first");
        small.clear();
        check(small.size() == 0, "clear");
        check(UniqueIdsKt.availableHeap() > 10L << 20, "memory is estimated");
    }
}
