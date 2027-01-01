import java.io.File;
import java.io.PrintStream;

// Inspect provider identities. Do not send log messages or start the game.
public final class Binding {
    private static String origin(Class<?> type) throws Exception {
        return new File(type.getProtectionDomain().getCodeSource().getLocation().toURI())
            .toPath().toRealPath().toString();
    }

    public static void main(String[] args) throws Exception {
        String major = System.getProperty("java.specification.version").replaceFirst("^1\\.", "");
        if (!args[1].equals(major)) throw new IllegalStateException("unexpected Java major");
        String bridge = null;
        if ("slf4j".equals(args[2])) {
            Class<?> api = Class.forName("org.slf4j.LoggerFactory");
            Object factory = api.getMethod("getILoggerFactory").invoke(null);
            bridge = "SLF4J\t" + origin(api) + "\t" + factory.getClass().getName() + "\t"
                + origin(factory.getClass());
        }
        // Leave provider startup output in its original encoding.
        Class<?> manager = Class.forName("org.apache.logging.log4j.LogManager");
        Object context = manager.getMethod("getContext", boolean.class).invoke(null, false);
        Class<?> core = Class.forName("org.apache.logging.log4j.core.LoggerContext");
        if (!Boolean.TRUE.equals(core.getMethod("isStarted").invoke(context)))
            throw new IllegalStateException("logging context did not start");
        // Both this class and the pinned LayoutIdentity reader write to System.out.
        System.out.flush();
        System.setOut(new PrintStream(System.out, true, "UTF-8"));
        System.out.println("BINDING\t1");
        System.out.println("PLATFORM\t" + System.getProperty("os.name") + "\t" + System.getProperty("os.arch"));
        if (bridge != null) System.out.println(bridge);
        LayoutIdentity.main(new String[]{args[0]});
    }
}
