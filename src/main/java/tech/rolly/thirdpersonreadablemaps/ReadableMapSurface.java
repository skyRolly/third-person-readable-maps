package tech.rolly.thirdpersonreadablemaps;

import com.mojang.blaze3d.platform.GlStateManager;
import net.minecraft.client.MinecraftClient;
import net.minecraft.client.render.BufferBuilder;
import net.minecraft.client.render.Tessellator;
import net.minecraft.client.render.VertexFormats;
import net.minecraft.item.FilledMapItem;
import net.minecraft.item.ItemStack;
import net.minecraft.item.map.MapState;
import net.minecraft.nbt.CompoundTag;
import net.minecraft.util.Identifier;
import org.lwjgl.opengl.GL11;
import org.lwjgl.opengl.GL13;
import org.lwjgl.opengl.GL14;

/** Draws both faces and available map data in the current hand transform. */
public final class ReadableMapSurface {
    private static final Identifier MAP_FACE = new Identifier("textures/map/map_background.png");

    private ReadableMapSurface() {}

    public static void draw(ItemStack stack, boolean compact, boolean leftLayout, double distanceSquared) {
        MinecraftClient client = MinecraftClient.getInstance();
        if (client.world == null) return;
        // The historical getter falls back to map zero for a missing tag and
        // coerces malformed numeric values into unrelated integer IDs.
        CompoundTag tag = stack.getTag();
        MapState data = hasMapId(tag)
                ? FilledMapItem.getMapState(stack, client.world) : null;
        if (compact) {
            GlStateManager.rotatef(160f, 0f, 1f, 0f);
            GlStateManager.rotatef(180f, 0f, 0f, 1f);
            GlStateManager.scalef(0.38f, 0.38f, 0.38f);
            GlStateManager.translatef(-0.1f, -1.2f, 0f);
            GlStateManager.scalef(0.0098125f, 0.0098125f, 0.0098125f);
        } else {
            GlStateManager.rotatef(leftLayout ? 154.5f : 155f, 0f, 1f, 0f);
            GlStateManager.rotatef(leftLayout ? 166.5f : 213.5f, 0f, 0f, 1f);
            GlStateManager.scalef(0.38f, 0.38f, 0.38f);
            if (leftLayout) GlStateManager.translatef(0.585f, -1.225f, 0.15f);
            else GlStateManager.translatef(-0.955f, -1.8f, 0f);
            GlStateManager.scalef(0.0138125f, 0.0138125f, 0.0138125f);
        }
        // Follow the 1.14 first-person map renderer's lighting and texture path.
        boolean lightingWasEnabled = GL11.glIsEnabled(GL11.GL_LIGHTING);
        boolean blendWasEnabled = GL11.glIsEnabled(GL11.GL_BLEND);
        boolean alphaTestWasEnabled = GL11.glIsEnabled(GL11.GL_ALPHA_TEST);
        int blendSrcRgb = GL11.glGetInteger(GL14.GL_BLEND_SRC_RGB);
        int blendDstRgb = GL11.glGetInteger(GL14.GL_BLEND_DST_RGB);
        int blendSrcAlpha = GL11.glGetInteger(GL14.GL_BLEND_SRC_ALPHA);
        int blendDstAlpha = GL11.glGetInteger(GL14.GL_BLEND_DST_ALPHA);
        float[] color = new float[4];
        GL11.glGetFloatv(GL11.GL_CURRENT_COLOR, color);
        int activeTexture = GL11.glGetInteger(GL13.GL_ACTIVE_TEXTURE);
        int boundTexture = GL11.glGetInteger(GL11.GL_TEXTURE_BINDING_2D);
        GlStateManager.disableLighting();
        try {
            client.getTextureManager().bindTexture(MAP_FACE);
            Tessellator tessellator = Tessellator.getInstance();
            BufferBuilder buffer = tessellator.getBuffer();
            buffer.begin(7, VertexFormats.POSITION_TEXTURE);
            MapBacking backing = data == null ? MapBacking.FLAT : MapBacking.RECESSED;
            float scale = MapBacking.depthScale(distanceSquared);
            drawFace(buffer, backing, scale, false);
            drawFace(buffer, backing, scale, true);
            tessellator.draw();
            if (data != null) client.gameRenderer.getMapRenderer().draw(data, false);
        } finally {
            try {
                // The 1.14 map renderer changes blending, alpha testing and
                // sometimes the current color. Restore the caller's state.
                GlStateManager.blendFuncSeparate(blendSrcRgb, blendDstRgb, blendSrcAlpha, blendDstAlpha);
                if (blendWasEnabled) GlStateManager.enableBlend();
                else GlStateManager.disableBlend();
                if (alphaTestWasEnabled) GlStateManager.enableAlphaTest();
                else GlStateManager.disableAlphaTest();
                GlStateManager.color4f(color[0], color[1], color[2], color[3]);
            } finally {
                try {
                    // Use the state manager so its texture cache follows OpenGL.
                    GlStateManager.activeTexture(activeTexture);
                    GlStateManager.bindTexture(boundTexture);
                } finally {
                    if (lightingWasEnabled) GlStateManager.enableLighting();
                    else GlStateManager.disableLighting();
                }
            }
        }
    }

    private static boolean hasMapId(CompoundTag tag) {
        if (tag == null || !tag.contains("map", 99)) return false;
        double id = tag.getDouble("map");
        return Double.isFinite(id) && id >= Integer.MIN_VALUE && id <= Integer.MAX_VALUE && id == Math.rint(id);
    }

    private static void drawFace(BufferBuilder buffer, MapBacking backing, float scale, boolean reverse) {
        for (int i = 0; i < backing.size(); i++) {
            MapBacking.Vertex v = backing.vertex(i, reverse);
            buffer.vertex(v.x, v.y, v.scaledZ(scale)).texture(v.u, v.v).next();
        }
    }
}
