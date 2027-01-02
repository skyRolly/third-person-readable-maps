import java.lang.classfile.ClassFile;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

// Read module resources. Never instantiate an engine, context or provider.
public final class EngineTypes {
    public static void main(String[] args) throws Exception {
        if (args.length != 1 || Runtime.version().feature() != 25) {
            throw new IllegalArgumentException("Expected Java 25 and an output path");
        }
        Path modules = FileSystems.getFileSystem(URI.create("jrt:/")).getPath("/modules");
        ClassFile parser = ClassFile.of();
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        List<String> records = new ArrayList<>();
        int count = 0;
        try (var paths = Files.walk(modules)) {
            for (Path path : paths.filter(p -> p.toString().endsWith(".class")).toList()) {
                byte[] bytes = Files.readAllBytes(path);
                var model = parser.parse(bytes);
                count++;
                if (model.superclass().isEmpty()) continue;
                String parent = model.superclass().get().asInternalName();
                if (parent.equals("javax/net/ssl/SSLEngine") || parent.equals("javax/net/ssl/SSLContextSpi")) {
                    records.add(parent + "\t" + model.thisClass().asInternalName() + "\t"
                            + HexFormat.of().formatHex(digest.digest(bytes)));
                }
            }
        }
        records.sort(null);
        records.addFirst(Integer.toString(count));
        Files.write(Path.of(args[0]), records, StandardCharsets.US_ASCII, StandardOpenOption.CREATE_NEW);
    }
}
