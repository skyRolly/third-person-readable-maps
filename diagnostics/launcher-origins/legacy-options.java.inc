    static void setChannelOptions(
            Channel channel, Map<ChannelOption<?>, Object> options, InternalLogger logger) throws Throwable {
        setChannelOptions(channel, newOptionsArray(options), logger);
    }
