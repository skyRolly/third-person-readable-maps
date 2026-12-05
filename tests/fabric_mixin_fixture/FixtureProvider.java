package fixtureprovider;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collection;
import java.util.Collections;
import java.util.Set;
import net.fabricmc.loader.impl.game.GameProvider;
import net.fabricmc.loader.impl.game.patch.GameTransformer;
import net.fabricmc.loader.impl.launch.FabricLauncher;
import net.fabricmc.loader.impl.util.Arguments;

/** Minimal isolated game provider; the real Knot and Mixin perform transformation. */
public final class FixtureProvider implements GameProvider {
    private final GameTransformer transformer = new GameTransformer();
    private Path root() { return Paths.get(System.getProperty("fixture.root")); }
    public String getGameId() { return "fixture"; }
    public String getGameName() { return "Mixin linkage fixture"; }
    public String getRawGameVersion() { return "1.0.0"; }
    public String getNormalizedGameVersion() { return "1.0.0"; }
    public Collection<BuiltinMod> getBuiltinMods() { return Collections.emptyList(); }
    public String getEntrypoint() { return "game.Runner"; }
    public Path getLaunchDirectory() { return root(); }
    public boolean requiresUrlClassLoader() { return false; }
    public Set<BuiltinTransform> getBuiltinTransforms(String name) { return Collections.emptySet(); }
    public boolean isEnabled() { return true; }
    public boolean locateGame(FabricLauncher launcher, String[] args) {
        if (Boolean.getBoolean("fixture.reportCharset")) {
            System.out.println("fixture.defaultCharset=" + java.nio.charset.Charset.defaultCharset().name());
        }
        return true;
    }
    public void initialize(FabricLauncher launcher) {
        transformer.locateEntrypoints(launcher, Collections.singletonList(root().resolve("game.jar")));
    }
    public GameTransformer getEntrypointTransformer() { return transformer; }
    public void unlockClassPath(FabricLauncher launcher) { launcher.addToClassPath(root().resolve("game.jar")); }
    public void launch(ClassLoader loader) {
        try {
            String[] args = {System.getProperty("fixture.mode", "direct")};
            loader.loadClass(getEntrypoint()).getMethod("main", String[].class).invoke(null, (Object) args);
        } catch (ReflectiveOperationException e) { throw new RuntimeException(e); }
    }
    public Arguments getArguments() { return new Arguments(); }
    public String[] getLaunchArguments(boolean sanitize) { return new String[0]; }
    public boolean canOpenErrorGui() { return false; }
}
