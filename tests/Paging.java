import com.skapi.Requester;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;

/** Lists read page by page with fetchMore while the same query is started over: no page is lost, repeated or read for ever. The server is local. */
public class Paging {
    static final int PAGES = 5;
    static volatile CountDownLatch hold, waiting;
    static String url;
    static Requester r = new Requester("s", "o", "test", null, 20);

    @SuppressWarnings("unchecked")
    static Map<String, Object> page(boolean more) {
        Map<String, Object> data = new LinkedHashMap<>(), o = new LinkedHashMap<>();
        data.put("id", 1); o.put("limit", 1); o.put("fetchMore", more);
        return (Map<String, Object>) r.request(url, data, false, "POST", null, o, false, false, "application/json", false, null, null);
    }

    static String toEnd(int answersAt, Thread old) throws Exception {
        StringBuilder got = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            if (i == answersAt) { hold2.countDown(); old.join(); }
            Map<String, Object> res = page(i > 0);
            got.append(((List<?>) res.get("list")).get(0));
            if (Boolean.TRUE.equals(res.get("endOfList"))) return got.toString();
        }
        return "never ended: " + got;
    }
    static CountDownLatch hold2;
    static volatile int holdAt = 1;

    public static void main(String[] a) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.setExecutor(Executors.newCachedThreadPool(x -> { Thread t = new Thread(x); t.setDaemon(true); return t; }));
        s.createContext("/", x -> {
            Matcher m = Pattern.compile("\"p\":(\\d+)").matcher(new String(x.getRequestBody().readAllBytes()));
            int p = m.find() ? Integer.parseInt(m.group(1)) : 0;
            CountDownLatch h = p == holdAt ? hold : null;
            if (h != null) { hold = null; waiting.countDown(); try { h.await(5, TimeUnit.SECONDS); } catch (InterruptedException e) { } }
            byte[] b = ("{\"list\":[" + p + "],\"startKey\":" + (p + 1 < PAGES ? "{\"p\":" + (p + 1) + "}" : "\"end\"") + ",\"endOfList\":" + (p + 1 >= PAGES) + "}").getBytes();
            x.getResponseHeaders().add("content-type", "application/json");
            x.sendResponseHeaders(200, b.length); x.getResponseBody().write(b); x.close();
        });
        s.start();
        url = "http://127.0.0.1:" + s.getAddress().getPort() + "/list";
        r.setAdmin$skapi_kotlin(new LinkedHashMap<>()); r.setRecord$skapi_kotlin(new LinkedHashMap<>());
        boolean ok = true;
        String one = toEnd(-1, null);
        System.out.println(("01234".equals(one) ? "ok   " : "FAIL ") + "every page once: " + one); ok &= "01234".equals(one);
        for (int at = 0; at < 4; at++) {
            page(false);
            hold2 = hold = new CountDownLatch(1); waiting = new CountDownLatch(1);
            Thread old = new Thread(() -> page(true)); old.start(); waiting.await(5, TimeUnit.SECONDS);
            String got = toEnd(at, old);
            System.out.println(("01234".equals(got) ? "ok   " : "FAIL ") + "started over, the old page answers before page " + (at + 1) + ": " + got);
            ok &= "01234".equals(got);
        }
        holdAt = 0; CountDownLatch first = hold = new CountDownLatch(1); waiting = new CountDownLatch(1);
        Thread other = new Thread(() -> page(false)); other.start(); waiting.await(5, TimeUnit.SECONDS);
        String two = "" + ((List<?>) page(false).get("list")).get(0) + ((List<?>) page(true).get("list")).get(0);
        first.countDown(); other.join();
        System.out.println(("01".equals(two) ? "ok   " : "FAIL ") + "asked for again before its first page came: " + two); ok &= "01".equals(two);
        System.exit(ok ? 0 : 1);
    }
}
