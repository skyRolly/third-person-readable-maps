import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;

// Private, local-only URL list. No reflection into class internals or initialization.
public final class Origin extends URLClassLoader {
    // A second, resource-only view. No companion can define a class here.
    private Origin(URL[] urls) {
        super(urls, null);
    }

    @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
        throw new ClassNotFoundException(name);
    }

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

    static void resources(String line) throws Exception {
        String[] fields = line.split("\t", -1);
        if (fields.length < 7 || fields.length % 3 != 1) throw new IOException("invalid resource plan");
        String name = fields[0];
        URL[] urls = new URL[fields.length / 3];
        for (int i = 0; i < urls.length; i++) {
            int offset = 1 + 3 * i;
            Path path = Paths.get(fields[offset]).toRealPath();
            if (!Files.isRegularFile(path) || !digest(Files.newInputStream(path)).equals(fields[offset+1]))
                throw new IOException("resource archive changed");
            try (java.util.jar.JarFile jar = new java.util.jar.JarFile(path.toFile())) {
                java.util.jar.Manifest manifest = jar.getManifest();
                if (manifest != null && manifest.getMainAttributes().getValue("Class-Path") != null)
                    throw new IOException("external class path");
            }
            urls[i] = path.toUri().toURL();
        }
        try (Origin view = new Origin(urls)) {
            URL first = view.findResource(name);
            List<URL> all = Collections.list(view.findResources(name));
            if (first == null || all.size() != urls.length || !first.equals(all.get(0)))
                throw new IOException("wrong first resource or count " + name);
            for (int i = 0; i < urls.length; i++) {
                URLConnection conn = all.get(i).openConnection();
                conn.setUseCaches(false);
                if (!(conn instanceof JarURLConnection) ||
                    !urls[i].equals(((JarURLConnection)conn).getJarFileURL()))
                    throw new IOException("wrong resource order " + name);
                String hash = digest(conn.getInputStream());
                if (!hash.equals(fields[3 + 3 * i])) throw new IOException("wrong resource bytes " + name);
                System.out.println("COPY\t" + name + "\t" + i + "\t" + fields[2 + 3 * i] + "\t" + hash);
            }
        }
    }

    // Registry metadata only. Never request an SSLContext, engine, key store or network connection.
    private static void printTlsServices() throws IOException {
        Provider[] providers = Security.getProviders("SSLContext.TLS");
        if (providers == null || providers.length == 0) throw new IOException("no TLS service");
        StringBuilder line = new StringBuilder("TLS\t").append(providers.length);
        for (Provider provider : providers) {
            Provider.Service service = provider.getService("SSLContext", "TLS");
            if (service == null || !provider.getName().matches("[A-Za-z0-9_.-]+") ||
                !service.getClassName().matches("[A-Za-z0-9_.$]+"))
                throw new IOException("invalid TLS service registration");
            line.append('\t').append(provider.getName()).append('\t').append(service.getClassName());
        }
        System.out.println(line);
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
        // Several component markers can refer to the same physical JAR.
        URL[] archives = new LinkedHashSet<>(urls).toArray(new URL[0]);
        try (URLClassLoader loader = new URLClassLoader(archives, ClassLoader.getSystemClassLoader().getParent())) {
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
        for (String line : Files.readAllLines(Paths.get(args[2]), StandardCharsets.UTF_8))
            resources(line);
        // Only ask the host loader. The marker loader and archive indexes are separate.
        StringBuilder resources = new StringBuilder("SYSTEM");
        for (int i = 3; i < args.length; i++) {
            boolean present = ClassLoader.getSystemResources(args[i]).hasMoreElements();
            resources.append('\t').append(present ? '1' : '0');
        }
        System.out.println(resources);
        printTlsServices();
    }
}
