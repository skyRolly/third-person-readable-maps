import java.io.File;

// Inspect provider identities. Do not send log messages or start the game.
public final class Binding {
    private static String origin(Class<?> type) throws Exception {
        return new File(type.getProtectionDomain().getCodeSource().getLocation().toURI())
            .toPath().toRealPath().toString();
    }

    public static void main(String[] args) throws Exception {
        String major = System.getProperty("java.specification.version").replaceFirst("^1\\.", "");
        if (!args[1].equals(major)) throw new IllegalStateException("unexpected Java major");
        System.out.println("PLATFORM\t" + System.getProperty("os.name") + "\t" + System.getProperty("os.arch"));
        if ("slf4j".equals(args[2])) {
            Class<?> api = Class.forName("org.slf4j.LoggerFactory");
            Object factory = api.getMethod("getILoggerFactory").invoke(null);
            System.out.println("SLF4J\t" + origin(api) + "\t" + factory.getClass().getName() + "\t"
                + origin(factory.getClass()));
        }
        LayoutIdentity.main(new String[]{args[0]});
    }
}
