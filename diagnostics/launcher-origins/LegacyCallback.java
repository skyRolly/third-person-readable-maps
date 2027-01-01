import com.google.common.util.concurrent.FutureCallback;
import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.SettableFuture;

import java.io.File;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;

/** Run fixed in-memory futures only. The client is never on this class path. */
public final class LegacyCallback {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static final class Receipt implements FutureCallback<String> {
        int calls;
        String value;
        Throwable failure;
        Thread thread;

        public void onSuccess(String result) {
            calls++;
            value = result;
            thread = Thread.currentThread();
        }

        public void onFailure(Throwable cause) {
            calls++;
            failure = cause;
            thread = Thread.currentThread();
        }

        void checkThread(Thread expected) {
            check(calls == 1 && thread == expected);
        }
    }

    public static void main(String[] args) throws Exception {
        File origin = new File(Futures.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        check(Files.isSameFile(origin.toPath(), new File(args[0]).toPath()));
        check(System.getProperty("java.specification.version").equals(args[1]));
        MethodType type = MethodType.methodType(void.class, ListenableFuture.class, FutureCallback.class);
        try {
            MethodHandles.publicLookup().findStatic(Futures.class, "addCallback", type);
        } catch (NoSuchMethodException absent) {
            System.out.println("no-two-argument-callback");
            return;
        }

        Thread current = Thread.currentThread();
        Receipt direct = new Receipt();
        Futures.addCallback(Futures.immediateFuture("map"), direct);
        direct.checkThread(current);
        check("map".equals(direct.value) && direct.failure == null);

        Receipt deferred = new Receipt();
        SettableFuture<String> later = SettableFuture.create();
        Futures.addCallback(later, deferred);
        check(deferred.calls == 0);
        Thread worker = new Thread(() -> check(later.set("item")));
        worker.setDaemon(true);
        worker.start();
        worker.join(10000);
        check(!worker.isAlive());
        deferred.checkThread(worker);
        check("item".equals(deferred.value) && deferred.failure == null && !later.set("again"));

        Receipt failed = new Receipt();
        Exception marker = new Exception("local");
        Futures.addCallback(Futures.<String>immediateFailedFuture(marker), failed);
        failed.checkThread(current);
        check(failed.failure == marker && failed.value == null);

        Receipt cancelled = new Receipt();
        SettableFuture<String> empty = SettableFuture.create();
        Futures.addCallback(empty, cancelled);
        check(empty.cancel(false));
        cancelled.checkThread(current);
        check(cancelled.failure instanceof CancellationException && cancelled.value == null);

        Receipt queued = new Receipt();
        List<Runnable> queue = new ArrayList<>();
        Futures.addCallback(Futures.immediateFuture("other"), queued, queue::add);
        check(queued.calls == 0 && queue.size() == 1);
        queue.remove(0).run();
        queued.checkThread(current);
        check("other".equals(queued.value) && queued.failure == null);
        System.out.println("immediate deferred failure cancelled explicit-executor");
    }
}
