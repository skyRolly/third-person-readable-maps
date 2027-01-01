import java.io.File;
import java.net.URL;
import java.util.Map;
import java.util.TreeMap;

// Read the active public logger configuration. Do not create or send a log event.
public final class LayoutIdentity {
    private static Object query(Object obj, String type, String method) throws Exception {
        return Class.forName("org.apache.logging.log4j.core." + type).getMethod(method).invoke(obj);
    }
    private static String jar(Class<?> type) throws Exception {
        URL url = type.getProtectionDomain().getCodeSource().getLocation();
        return new File(url.toURI()).toPath().toRealPath().toString();
    }
    public static void main(String[] args) throws Exception {
        Class<?> manager = Class.forName("org.apache.logging.log4j.LogManager");
        Object ctx = manager.getMethod("getContext", boolean.class).invoke(null, false);
        try {
            Object config = query(ctx, "LoggerContext", "getConfiguration");
            Object source = query(config, "config.Configuration", "getConfigurationSource");
            File file = (File) query(source, "config.ConfigurationSource", "getFile");
            if (file == null || !file.toPath().toRealPath().equals(new File(args[0]).toPath().toRealPath()))
                throw new IllegalStateException("different configuration");
            Object root = query(config, "config.Configuration", "getRootLogger");
            Map<?, ?> map = (Map<?, ?>) query(root, "config.LoggerConfig", "getAppenders");
            System.out.println("JAVA\t" + System.getProperty("java.runtime.version"));
            System.out.println("API\t" + jar(manager));
            System.out.println("CORE\t" + jar(config.getClass()));
            Map<String, String> lines = new TreeMap<>();
            for (Map.Entry<?, ?> item : map.entrySet()) {
                Object appender = item.getValue();
                Object layout = query(appender, "Appender", "getLayout");
                if (layout == null) throw new IllegalStateException("no layout");
                String pattern = layout.getClass().getSimpleName().equals("PatternLayout")
                    ? (String) query(layout, "layout.PatternLayout", "getConversionPattern") : "-";
                lines.put((String) item.getKey(), appender.getClass().getName() + "\t"
                    + jar(appender.getClass()) + "\t" + layout.getClass().getName() + "\t"
                    + jar(layout.getClass()) + "\t" + pattern);
            }
            for (Map.Entry<String, String> entry : lines.entrySet())
                System.out.println("ROOT\t" + entry.getKey() + "\t" + entry.getValue());
            System.out.println("CONFIGURED");
        } finally {
            query(ctx, "LoggerContext", "stop");
        }
    }
}
