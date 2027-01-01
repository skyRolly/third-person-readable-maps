  /** Compatibility for callers compiled against the two-argument Guava 21.0 API. */
  @Deprecated
  public static <V extends @Nullable Object> void addCallback(
      ListenableFuture<V> future, FutureCallback<? super V> callback) {
    addCallback(future, callback, MoreExecutors.directExecutor());
  }
