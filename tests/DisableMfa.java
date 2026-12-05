// Offline checks for the 2.9.0 MFA changes: disableMfa(code, password) needs a current authenticator
// code or the account password, and enableMfa(code, password) with a password signs out every other
// session and keeps this one. No network calls: the Cognito user pool API is answered by an OkHttp
// interceptor, and the session is a fake one set on the core directly.
//
// The repo has no test source set, so this is a single-file Java program run against the built
// skapi-kotlin and skapi-java jars. It calls the internal core functions (UserKt.disableMfa,
// UserKt.enableMfa) directly:
// Kotlin "internal" is public in the bytecode.
//
//   ./tests/disable-mfa.sh

import com.skapi.Core;
import com.skapi.Session;
import com.skapi.Skapi;
import com.skapi.SkapiException;
import com.skapi.UserKt;
import com.skapi.UserPool;
import com.skapi.java.SkapiJava;

import okhttp3.Interceptor;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okio.Buffer;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public class DisableMfa {
    static final String PROJECT_ID = "abcdefgh-0ijkl-11111111-2222-3333-4444-555555555555";
    static final String USERNAME = "abcdefgh-0ijkl-user";

    static final String NO_PROOF = "A current code from the authenticator app (\"code\") or the account password (\"password\") is required to turn off MFA.";
    static final String BAD_CODE = "\"code\" should be the 6 digit code from the authenticator app.";
    static final String OPENID = "This session was signed in with an OpenID provider and has no password to check. Give a current code from the authenticator app instead.";
    static final String WRONG_PASSWORD = "The password is not this account's current password.";
    static final String OK = "SUCCESS: MFA has been disabled.";
    /** The access token a password sign-in hands out. */
    static final String NEW_ACCESS = jwt(System.currentTimeMillis() / 1000 + 86400) + "new";

    interface Body { void run() throws Exception; }

    static final List<Object[]> TESTS = new ArrayList<>();

    static void test(String name, Body body) { TESTS.add(new Object[]{name, body}); }

    static void eq(Object got, Object want, String what) {
        if (!Objects.equals(got, want)) throw new AssertionError(what + ": expected " + want + ", got " + got);
    }

    static void ok(boolean cond, String what) {
        if (!cond) throw new AssertionError(what);
    }

    // ---- the fake user pool ----------------------------------------------------------------------

    /** What the fake Cognito answers. Reset before each test. */
    static boolean mfaOn;
    static String rightCode;
    /** VerifySoftwareToken: an error type to answer with instead, or a Status other than SUCCESS. */
    static String verifyError;
    static String verifyStatus;
    /** RespondToAuthChallenge (PASSWORD_VERIFIER): whether the password counts as right. */
    static boolean passwordRight;
    /** RespondToAuthChallenge: refuse every sign-in after the first password check (the sign-in again). */
    static boolean reauthFails;
    static int passwordAnswers;
    /** The access token SetUserMFAPreference was called with. */
    static String preferenceToken;
    /** Every call: "Operation" or "Operation:UserCode". */
    static final List<String> calls = new ArrayList<>();

    static Response answer(Request req, int code, String json) {
        return new Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(code).message(code == 200 ? "OK" : "Bad Request")
            .body(ResponseBody.create(json, MediaType.get("application/x-amz-json-1.1"))).build();
    }

    static String err(String type, String message) {
        return "{\"__type\":\"" + type + "\",\"message\":\"" + message + "\"}";
    }

    static final Interceptor FAKE_COGNITO = chain -> {
        Request req = chain.request();
        String target = req.header("X-Amz-Target");
        if (target == null) throw new AssertionError("unexpected request to " + req.url());
        String op = target.substring(target.indexOf('.') + 1);
        Buffer buf = new Buffer();
        if (req.body() != null) req.body().writeTo(buf);
        String body = buf.readUtf8();
        switch (op) {
            case "GetUser":
                calls.add(op);
                return answer(req, 200, "{\"Username\":\"" + USERNAME + "\",\"UserMFASettingList\":" + (mfaOn ? "[\"SOFTWARE_TOKEN_MFA\"]" : "[]") + "}");
            case "VerifySoftwareToken": {
                String userCode = body.replaceAll("(?s).*\"UserCode\":\"([^\"]*)\".*", "$1");
                calls.add(op + ":" + userCode);
                if (verifyError != null) return answer(req, 400, err(verifyError, "refused"));
                if (verifyStatus != null) return answer(req, 200, "{\"Status\":\"" + verifyStatus + "\"}");
                if (!userCode.equals(rightCode)) return answer(req, 400, err("EnableSoftwareTokenMFAException", "Code mismatch"));
                return answer(req, 200, "{\"Status\":\"SUCCESS\"}");
            }
            case "SetUserMFAPreference":
                calls.add(op);
                preferenceToken = body.replaceAll("(?s).*\"AccessToken\":\"([^\"]*)\".*", "$1");
                if (body.contains("\"Enabled\":false")) mfaOn = false;
                if (body.contains("\"Enabled\":true")) mfaOn = true;
                return answer(req, 200, "{}");
            case "GlobalSignOut":
                calls.add(op);
                return answer(req, 200, "{}");
            case "InitiateAuth":
                calls.add(op);
                return answer(req, 200, "{\"ChallengeName\":\"PASSWORD_VERIFIER\",\"Session\":\"s\",\"ChallengeParameters\":{"
                    + "\"SRP_B\":\"02\",\"SALT\":\"01\",\"SECRET_BLOCK\":\"c2VjcmV0\",\"USER_ID_FOR_SRP\":\"" + USERNAME + "\"}}");
            case "RespondToAuthChallenge":
                calls.add(op);
                passwordAnswers++;
                if (!passwordRight || (reauthFails && passwordAnswers > 1)) {
                    return answer(req, 400, err("NotAuthorizedException", "Incorrect username or password."));
                }
                // MFA on: a right password answers with the next step, as Cognito does. MFA off: tokens.
                if (mfaOn) return answer(req, 200, "{\"ChallengeName\":\"SOFTWARE_TOKEN_MFA\",\"Session\":\"s2\",\"ChallengeParameters\":{}}");
                return answer(req, 200, "{\"AuthenticationResult\":{\"IdToken\":\"" + newIdToken() + "\",\"AccessToken\":\"" + NEW_ACCESS
                    + "\",\"RefreshToken\":\"refresh2\",\"ExpiresIn\":3600,\"TokenType\":\"Bearer\"}}");
            default:
                throw new AssertionError("unexpected Cognito call " + op);
        }
    };

    // ---- the fake signed-in session --------------------------------------------------------------

    static String jwt(long exp) {
        Base64.Encoder b = Base64.getUrlEncoder().withoutPadding();
        String head = b.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payload = b.encodeToString(("{\"exp\":" + exp + ",\"iat\":" + (exp - 86400) + "}").getBytes(StandardCharsets.UTF_8));
        return head + "." + payload + ".sig";
    }

    static Core core;
    static Session session;

    /** The tokens a password sign-in hands out: an id token for the same user of this project. */

    static String newIdToken() {
        long exp = System.currentTimeMillis() / 1000 + 86400;
        Base64.Encoder b = Base64.getUrlEncoder().withoutPadding();
        String payload = "{\"exp\":" + exp + ",\"iat\":" + (exp - 86400) + ",\"custom:service\":\"" + core.getService()
            + "\",\"sub\":\"u1\",\"email\":\"user@example.com\",\"cognito:username\":\"" + USERNAME + "\"}";
        return b.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
            + b.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".sig";
    }

    static Map<String, Object> map(Object... kv) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) out.put((String) kv[i], kv[i + 1]);
        return out;
    }

    static void signIn(Map<String, Object> user) {
        core = new Skapi(PROJECT_ID).getCore$skapi_kotlin();
        core.setConnection(map("service_name", "Test"));
        core.setPool(new UserPool("eu-west-1_TESTPOOL", "testclient", core.getStorage(),
            new OkHttpClient.Builder().addInterceptor(FAKE_COGNITO).build()));
        core.setRestored(true);
        long exp = System.currentTimeMillis() / 1000 + 86400;
        session = new Session(jwt(exp), jwt(exp), "refresh", 0L);
        core.setSession(session);
        core.setCognitoUsername(USERNAME);
        core.setUser(user);
    }

    static String disable(String code, String password) {
        return UserKt.disableMfa(core, code, password);
    }

    static SkapiException fails(Body body) throws Exception {
        try {
            body.run();
        } catch (SkapiException e) {
            return e;
        }
        throw new AssertionError("expected a SkapiException");
    }

    static void error(SkapiException e, String code, String message) {
        eq(e.getCode(), code, "error code");
        eq(e.getMessage(), message, "error message");
    }

    static boolean changed() { return calls.contains("SetUserMFAPreference"); }

    static String enable(String code, String password) {
        return UserKt.enableMfa(core, code, password);
    }

    static final String ENABLED = "SUCCESS: MFA has been enabled.";
    static final String OPENID_ENABLE = "This session was signed in with an OpenID provider and has no password to check. Turn on MFA without \"password\".";
    static final String REAUTH_FAILED = "Every session was signed out, but this one could not sign in again. MFA is still off: sign in and turn it on again.";

    public static void main(String[] args) throws Exception {
        test("version is 2.9.0", () -> eq(com.skapi.CoreKt.SKAPI_VERSION, "2.9.0", "SKAPI_VERSION"));

        test("Java API: disableMfa(code) and disableMfa(code, password)", () -> {
            eq(SkapiJava.class.getMethod("disableMfa", String.class).getReturnType().getSimpleName(), "CompletableFuture", "disableMfa(String)");
            eq(SkapiJava.class.getMethod("disableMfa", String.class, String.class).getReturnType().getSimpleName(), "CompletableFuture", "disableMfa(String, String)");
        });

        test("no proof: INVALID_PARAMETER, before any request", () -> {
            error(fails(() -> disable(null, null)), "INVALID_PARAMETER", NO_PROOF);
            error(fails(() -> disable("", "")), "INVALID_PARAMETER", NO_PROOF);
            eq(calls, new ArrayList<String>(), "calls");
        });

        test("bad code: INVALID_PARAMETER, before any request", () -> {
            error(fails(() -> disable("12345", null)), "INVALID_PARAMETER", BAD_CODE);
            error(fails(() -> disable("abcdef", "password1")), "INVALID_PARAMETER", BAD_CODE);
            eq(calls, new ArrayList<String>(), "calls");
        });

        test("signed out: User login is required.", () -> {
            core.setUser(null);
            core.setSession(null);
            error(fails(() -> disable("123456", null)), "INVALID_REQUEST", "User login is required.");
        });

        test("anonymous account is refused", () -> {
            core.setUser(map("user_id", "u1", "anonymous", true));
            error(fails(() -> disable("123456", null)), "INVALID_REQUEST", "Anonymous accounts cannot turn off MFA.");
            eq(calls, new ArrayList<String>(), "calls");
        });

        test("already off: success with no check", () -> {
            mfaOn = false;
            eq(disable("000000", null), OK, "result");
            eq(disable(null, "anything"), OK, "result");
            eq(calls, java.util.Arrays.asList("GetUser", "GetUser"), "calls");
        });

        test("wrong code: INVALID_CODE, MFA stays on", () -> {
            error(fails(() -> disable("000000", null)), "INVALID_CODE", "Incorrect authenticator code.");
            ok(!changed(), "SetUserMFAPreference was called");
            ok(mfaOn, "MFA turned off");
        });

        test("code already used: INVALID_CODE with its own message", () -> {
            verifyError = "ExpiredCodeException";
            error(fails(() -> disable("123456", null)), "INVALID_CODE", "This authenticator code was already used. Wait for the next code.");
            ok(!changed(), "SetUserMFAPreference was called");
        });

        test("too many attempts: REQUEST_EXCEED", () -> {
            verifyError = "TooManyFailedAttemptsException";
            error(fails(() -> disable("123456", null)), "REQUEST_EXCEED", "Too many attempts. Please try again later.");
            verifyError = "LimitExceededException";
            error(fails(() -> disable("123456", null)), "REQUEST_EXCEED", "Too many attempts. Please try again later.");
            ok(!changed(), "SetUserMFAPreference was called");
        });

        test("Status other than SUCCESS: INVALID_CODE", () -> {
            verifyStatus = "ERROR";
            error(fails(() -> disable("123456", null)), "INVALID_CODE", "Incorrect authenticator code.");
            ok(!changed(), "SetUserMFAPreference was called");
        });

        test("right code (spaces stripped): MFA off", () -> {
            eq(disable(" 123 456 ", null), OK, "result");
            eq(calls, java.util.Arrays.asList("GetUser", "VerifySoftwareToken:123456", "SetUserMFAPreference"), "calls");
            ok(!mfaOn, "MFA still on");
        });

        test("both given: the code is used, the password is not checked", () -> {
            passwordRight = false;
            eq(disable("123456", "wrong password"), OK, "result");
            ok(!calls.contains("InitiateAuth"), "the password was checked");
            ok(!mfaOn, "MFA still on");
        });

        test("wrong password: INCORRECT_USERNAME_OR_PASSWORD, MFA stays on, session kept", () -> {
            passwordRight = false;
            error(fails(() -> disable(null, "wrong password")), "INCORRECT_USERNAME_OR_PASSWORD", WRONG_PASSWORD);
            eq(calls, java.util.Arrays.asList("GetUser", "InitiateAuth", "RespondToAuthChallenge"), "calls");
            ok(mfaOn, "MFA turned off");
            ok(core.getSession() == session, "session replaced");
        });

        test("right password: MFA off, session kept", () -> {
            passwordRight = true;
            eq(disable(null, "right password"), OK, "result");
            eq(calls, java.util.Arrays.asList("GetUser", "InitiateAuth", "RespondToAuthChallenge", "SetUserMFAPreference"), "calls");
            ok(!mfaOn, "MFA still on");
            ok(core.getSession() == session, "session replaced");
            eq(core.getCognitoUsername(), USERNAME, "cognitoUsername");
        });

        test("OpenID session (password the server handed the SDK): a password is INVALID_REQUEST, a code works", () -> {
            core.markOpenIdPassword(USERNAME, true, null);
            passwordRight = true;
            error(fails(() -> disable(null, "some password")), "INVALID_REQUEST", OPENID);
            ok(!calls.contains("InitiateAuth"), "the password was checked");
            ok(mfaOn, "MFA turned off");
            eq(disable("123456", null), OK, "result with a code");
            ok(!mfaOn, "MFA still on");
        });

        // ---- enableMfa(code, password) ----

        test("enable, Java API: enableMfa(code) and enableMfa(code, password)", () -> {
            SkapiJava.class.getMethod("enableMfa", String.class);
            SkapiJava.class.getMethod("enableMfa", String.class, String.class);
        });

        test("enable without password: old behaviour, no GlobalSignOut", () -> {
            mfaOn = false;
            eq(enable("123456", null), ENABLED, "result");
            eq(calls, java.util.Arrays.asList("VerifySoftwareToken:123456", "SetUserMFAPreference"), "calls");
            ok(mfaOn, "MFA still off");
            ok(core.getSession() == session, "session replaced");
        });

        test("enable, wrong code: INVALID_CODE, nothing changed", () -> {
            mfaOn = false;
            error(fails(() -> enable("000000", null)), "INVALID_CODE", "Incorrect authenticator code.");
            passwordRight = true;
            error(fails(() -> enable("000000", "right password")), "INVALID_CODE", "Incorrect authenticator code.");
            ok(!changed(), "SetUserMFAPreference was called");
            ok(!calls.contains("GlobalSignOut"), "GlobalSignOut was called");
            ok(!mfaOn, "MFA turned on");
            ok(core.getSession() == session, "session replaced");
        });

        test("enable, wrong password: INCORRECT_USERNAME_OR_PASSWORD, nothing changed", () -> {
            mfaOn = false;
            passwordRight = false;
            error(fails(() -> enable("123456", "wrong password")), "INCORRECT_USERNAME_OR_PASSWORD", WRONG_PASSWORD);
            eq(calls, java.util.Arrays.asList("GetUser", "InitiateAuth", "RespondToAuthChallenge"), "calls");
            ok(!mfaOn, "MFA turned on");
            ok(core.getSession() == session, "session replaced");
        });

        test("enable with password: check, code, GlobalSignOut, sign-in again, then MFA on with the new token", () -> {
            mfaOn = false;
            passwordRight = true;
            eq(enable("123456", "right password"), ENABLED, "result");
            eq(calls, java.util.Arrays.asList("GetUser", "InitiateAuth", "RespondToAuthChallenge", "VerifySoftwareToken:123456",
                "GlobalSignOut", "InitiateAuth", "RespondToAuthChallenge", "SetUserMFAPreference"), "calls");
            ok(mfaOn, "MFA still off");
            ok(core.getSession() != session, "session not replaced");
            eq(core.getSession().getAccessToken().getJwtToken(), NEW_ACCESS, "new access token");
            eq(preferenceToken, NEW_ACCESS, "SetUserMFAPreference token");
            eq(core.getCognitoUsername(), USERNAME, "cognitoUsername");
            eq(core.getUser().get("user_id"), "u1", "same user");
            eq(core.getStorage().getItem("CognitoIdentityServiceProvider.testclient." + USERNAME + ".accessToken"), NEW_ACCESS, "stored access token");
        });

        test("enable with password on an account that already has MFA on: no sign-out", () -> {
            mfaOn = true;
            passwordRight = true;
            eq(enable("123456", "right password"), ENABLED, "result");
            eq(calls, java.util.Arrays.asList("GetUser", "InitiateAuth", "RespondToAuthChallenge", "VerifySoftwareToken:123456", "SetUserMFAPreference"), "calls");
            ok(core.getSession() == session, "session replaced");
        });

        test("enable, OpenID session with password: INVALID_REQUEST, nothing changed; without password works", () -> {
            mfaOn = false;
            core.markOpenIdPassword(USERNAME, true, null);
            error(fails(() -> enable("123456", "some password")), "INVALID_REQUEST", OPENID_ENABLE);
            eq(calls, java.util.Arrays.asList("GetUser"), "calls");
            ok(!mfaOn, "MFA turned on");
            eq(enable("123456", null), ENABLED, "result without password");
            ok(mfaOn, "MFA still off");
        });

        test("enable, sign-in again fails: signed out locally, INVALID_REQUEST, MFA still off", () -> {
            mfaOn = false;
            passwordRight = true;
            reauthFails = true;
            error(fails(() -> enable("123456", "right password")), "INVALID_REQUEST", REAUTH_FAILED);
            ok(calls.contains("GlobalSignOut"), "GlobalSignOut not called");
            ok(!changed(), "SetUserMFAPreference was called");
            ok(!mfaOn, "MFA turned on");
            ok(core.getSession() == null, "session kept");
            ok(core.getUser() == null, "user kept");
            ok(core.getCognitoUsername() == null, "cognitoUsername kept");
        });

        int failed = 0;
        for (Object[] t : TESTS) {
            mfaOn = true;
            rightCode = "123456";
            verifyError = null;
            verifyStatus = null;
            passwordRight = false;
            reauthFails = false;
            passwordAnswers = 0;
            preferenceToken = null;
            calls.clear();
            signIn(map("user_id", "u1", "email", "user@example.com"));
            try {
                ((Body) t[1]).run();
                System.out.println("ok   " + t[0]);
            } catch (Throwable e) {
                failed++;
                System.out.println("FAIL " + t[0] + ": " + e);
                if (System.getenv("TRACE") != null) e.printStackTrace(System.out);
            }
        }
        System.out.println((TESTS.size() - failed) + "/" + TESTS.size() + " passed");
        if (failed > 0) System.exit(1);
    }
}
