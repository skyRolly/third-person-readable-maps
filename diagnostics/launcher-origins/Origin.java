import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;

// Private, local-only URL list. No reflection into class internals or initialization.
public final class Origin {
    static String digest(InputStream input) throws Exception {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        try (InputStream in = input) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) d.update(buf, 0, n);
        }
        StringBuilder out = new StringBuilder();
        for (byte b : d.digest()) out.append(String.format(Locale.ROOT, "%02x", b & 255));
        return out.toString();
    }

    public static void main(String[] args) throws Exception {
        String major = System.getProperty("java.specification.version").replaceFirst("^1\\.", "");
        if (!major.equals(args[0])) throw new IOException("wrong Java major");
        System.out.println("JVM\t" + major + "\t" + System.getProperty("java.runtime.version") + "\t" +
                           System.getProperty("os.name") + "\t" + System.getProperty("os.arch"));
        List<String[]> rows = new ArrayList<String[]>();
        List<URL> urls = new ArrayList<URL>();
        for (String line : Files.readAllLines(Paths.get(args[1]), StandardCharsets.UTF_8)) {
            String[] parts = line.split("\t");
            Path path = Paths.get(parts[0]).toRealPath();
            if (parts.length != 4 || !Files.isRegularFile(path) || !parts[1].equals(digest(Files.newInputStream(path))))
                throw new IOException("source digest mismatch");
            rows.add(parts);
            urls.add(path.toUri().toURL());
        }
        try (URLClassLoader loader = new URLClassLoader(urls.toArray(new URL[0]),
                                                          ClassLoader.getSystemClassLoader().getParent())) {
            for (int i = 0; i < rows.size(); i++) {
                String[] row = rows.get(i);
                String target = row[2];
                List<URL> results = Collections.list(loader.findResources(target));
                if (results.size() != 1) throw new IOException("missing or ambiguous marker " + target);
                URLConnection conn = results.get(0).openConnection();
                conn.setUseCaches(false);
                if (!(conn instanceof JarURLConnection) ||
                    !((JarURLConnection)conn).getJarFileURL().equals(urls.get(i)))
                    throw new IOException("unexpected marker source " + target);
                if (!digest(conn.getInputStream()).equals(row[3]))
                    throw new IOException("marker digest mismatch " + target);
                boolean isClass = target.endsWith(".class");
                if (isClass) {
                    String name = target.substring(0, target.length()-6).replace('/', '.');
                    Class<?> found = Class.forName(name, false, loader);
                    if (found.getClassLoader() != loader ||
                        !urls.get(i).equals(found.getProtectionDomain().getCodeSource().getLocation()))
                        throw new IOException("different class origin " + target);
                }
                System.out.println((isClass ? "DEFINED" : "RESOURCE") + "\t" + row[1] + "\t" + target + "\t" + row[3]);
            }
        }
    }
}
