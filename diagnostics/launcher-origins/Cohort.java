import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.bytes.ByteArrayEncoder;
import io.netty.handler.codec.http.DefaultHttpHeaders;
import io.netty.handler.logging.LoggingHandler;
import io.netty.util.ReferenceCountUtil;
import net.jpountz.lz4.LZ4Factory;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.impl.Log4jContextFactory;
import org.apache.logging.log4j.message.SimpleMessage;
import org.apache.logging.slf4j.Log4jLoggerFactory;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** Link against the selected APIs and exercise a private candidate in memory. */
public final class Cohort {
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }

    private static void source(Class<?> type, String name) throws Exception {
        Path jar = Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
        check(Files.isSameFile(jar, Path.of("sample", name + ".jar")));
    }

    public static void main(String[] args) throws Exception {
        check(args.length == 0 && Runtime.version().feature() == 25);
        source(ImmutableMap.class, "guava");
        source(LZ4Factory.class, "lz4-java");
        source(ByteBuf.class, "netty-buffer");
        source(EmbeddedChannel.class, "netty-transport");
        source(ByteArrayEncoder.class, "netty-codec-base");
        source(LoggingHandler.class, "netty-handler");
        source(DefaultHttpHeaders.class, "netty-codec-http");
        source(ReferenceCountUtil.class, "netty-common");
        source(SimpleMessage.class, "log4j-api");
        source(Log4jContextFactory.class, "log4j-core");
        source(Log4jLoggerFactory.class, "log4j-slf4j2-impl");
        source(LoggerFactory.class, "slf4j-api");
        check(LogManager.getFactory() instanceof Log4jContextFactory);
        check(LoggerFactory.getILoggerFactory() instanceof Log4jLoggerFactory);
        var values = ImmutableMap.of("kind", "map", "hand", "left");
        String label = String.join(" ", ImmutableList.copyOf(values.values()));
        check(new SimpleMessage(label).getFormattedMessage().equals("map left"));
        var lz4 = LZ4Factory.safeInstance();
        byte[] original = label.getBytes(StandardCharsets.US_ASCII);
        byte[] compressed = lz4.fastCompressor().compress(original);
        var channel = new EmbeddedChannel(new ByteArrayEncoder());
        try {
            check(channel.writeOutbound(compressed));
            ByteBuf packet = channel.readOutbound();
            try {
                byte[] bytes = new byte[packet.readableBytes()];
                packet.readBytes(bytes);
                check(Arrays.equals(bytes, compressed));
                byte[] decoded = lz4.safeDecompressor().decompress(bytes, original.length);
                check(Arrays.equals(decoded, original));
            } finally {
                packet.release();
            }
        } finally {
            channel.finishAndReleaseAll();
        }
        System.out.println("25 origins=12 providers=2 collections pure-java-lz4 embedded-channel");
    }
}
