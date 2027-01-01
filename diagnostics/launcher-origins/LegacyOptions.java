package io.netty.bootstrap;

import io.netty.channel.Channel;
import io.netty.channel.ChannelConfig;
import io.netty.channel.ChannelOption;
import io.netty.util.internal.logging.InternalLogger;

import java.io.File;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Link the original caller without initializing it. Exercise only the isolated comparison library. */
public final class LegacyOptions {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static void origin(Class<?> type, String path) throws Exception {
        File source = new File(type.getProtectionDomain().getCodeSource().getLocation().toURI());
        check(Files.isSameFile(source.toPath(), new File(path).toPath()));
    }

    private static MethodType signature(Class<?> options) {
        return MethodType.methodType(void.class, Channel.class, options, InternalLogger.class);
    }

    private static void link(String caller, String parent, boolean legacy) throws Exception {
        Class<?> bootstrap = Class.forName("io.netty.bootstrap.Bootstrap", false, LegacyOptions.class.getClassLoader());
        origin(bootstrap, caller);
        Class<?> base = bootstrap.getSuperclass();
        origin(base, parent);
        check(base == AbstractBootstrap.class);
        MethodHandles.Lookup lookup = MethodHandles.lookup();
        // Resolve inherited references which a library-only scan cannot see.
        lookup.findVirtual(io.netty.channel.EventLoop.class, "execute",
                MethodType.methodType(void.class, Runnable.class));
        check(io.netty.channel.EventLoop.class.getMethod("execute", Runnable.class)
                .getDeclaringClass() == java.util.concurrent.Executor.class);
        if (legacy) {
            for (Class<?> type : new Class<?>[]{io.netty.channel.ChannelFuture.class,
                                               io.netty.util.concurrent.Future.class}) {
                lookup.findVirtual(type, "isDone", MethodType.methodType(boolean.class));
                check(type.getMethod("isDone").getDeclaringClass() == java.util.concurrent.Future.class);
            }
            for (String name : new String[]{"DEFAULT_RESOLVER", "resolver"}) {
                check(bootstrap.getDeclaredField(name).getType().getName().equals("io.netty.resolver.AddressResolverGroup"));
            }
        }
        lookup.findStatic(bootstrap, "setChannelOptions", signature(Map.Entry[].class));
        if (!legacy) {
            System.out.println("array-entry");
            return;
        }
        MethodHandle bridge;
        try {
            bridge = lookup.findStatic(bootstrap, "setChannelOptions", signature(Map.class));
        } catch (NoSuchMethodException missing) {
            System.out.println("missing-map-entry");
            return;
        }
        check(lookup.revealDirect(bridge).getDeclaringClass() == base);
        System.out.println("map-entry");
    }

    private static void exercise(String parent) throws Throwable {
        // This process does not have Patchy, the game or any native classifier on its class path.
        origin(AbstractBootstrap.class, parent);
        ClassLoader loader = LegacyOptions.class.getClassLoader();
        List<Object> calls = new ArrayList<>();
        Map<ChannelOption<?>, Object> options = new LinkedHashMap<>();
        ChannelConfig config = (ChannelConfig) Proxy.newProxyInstance(loader, new Class<?>[]{ChannelConfig.class},
                (proxy, method, args) -> {
                    check(method.getName().equals("setOption") && args.length == 2);
                    calls.add(args[0]);
                    calls.add(args[1]);
                    return true;
                });
        Channel channel = (Channel) Proxy.newProxyInstance(loader, new Class<?>[]{Channel.class},
                (proxy, method, args) -> {
                    check(method.getName().equals("config"));
                    return config;
                });
        AbstractBootstrap.setChannelOptions(channel, options, null);
        check(calls.isEmpty());
        options.put(ChannelOption.AUTO_READ, Boolean.FALSE);
        options.put(ChannelOption.CONNECT_TIMEOUT_MILLIS, 1200);
        AbstractBootstrap.setChannelOptions(channel, options, null);
        check(options.size() == 2 && calls.equals(Arrays.asList(
                ChannelOption.AUTO_READ, Boolean.FALSE, ChannelOption.CONNECT_TIMEOUT_MILLIS, 1200)));
        System.out.println("empty-and-ordered-options");
    }

    public static void main(String[] args) throws Throwable {
        check(System.getProperty("java.specification.version").equals(args[0]));
        if (args[1].equals("exercise")) {
            exercise(args[2]);
        } else {
            check(args[1].equals("legacy") || args[1].equals("modern"));
            link(args[2], args[3], args[1].equals("legacy"));
        }
    }
}
