package tech.rolly.thirdpersonreadablemaps;

import com.mojang.blaze3d.vertex.PoseStack;
import com.mojang.blaze3d.vertex.VertexConsumer;
import com.mojang.math.Axis;
import net.minecraft.client.Minecraft;
import net.minecraft.client.renderer.MultiBufferSource;
import net.minecraft.client.renderer.RenderType;
import net.minecraft.nbt.CompoundTag;
import org.joml.Quaternionf;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.item.MapItem;
import net.minecraft.world.level.saveddata.maps.MapItemSavedData;

/** Renders map faces and map data in the holding hand coordinate space. */
public final class ReadableMapSurface {
    private static final RenderType BLANK_MAP_FACE = RenderType.text(
            new ResourceLocation("textures/map/map_background.png"));
    private static final RenderType FILLED_MAP_FACE = RenderType.text(
            new ResourceLocation("textures/map/map_background_checkerboard.png"));

    private ReadableMapSurface() {}

    public static void submitReadableMap(PoseStack mapTransform, MultiBufferSource mapQueue, ItemStack mapItemStack,
                            int mapPackedLight, boolean useCompactMap, boolean useLeftMapLayout,
                            double distanceSquared) {
        Minecraft mapClientInstance = Minecraft.getInstance();
        if (mapClientInstance.level == null) return;
        CompoundTag mapTag = mapItemStack.getTag();
        Integer readableMapId = hasMapId(mapTag) ? MapItem.getMapId(mapItemStack) : null;
        MapItemSavedData readableMapData = readableMapId != null
                ? MapItem.getSavedData(mapItemStack, mapClientInstance.level) : null;

        if (useCompactMap) {
            rotate(mapTransform, Axis.YP.rotationDegrees(160f));
            rotate(mapTransform, Axis.ZP.rotationDegrees(180f));
            mapTransform.scale(0.38f, 0.38f, 0.38f);
            mapTransform.translate(-0.1, -1.2, 0.0);
            mapTransform.scale(0.0098125f, 0.0098125f, 0.0098125f);
        } else {
            rotate(mapTransform, Axis.YP.rotationDegrees(useLeftMapLayout ? 154.5f : 155f));
            rotate(mapTransform, Axis.ZP.rotationDegrees(useLeftMapLayout ? 166.5f : 213.5f));
            mapTransform.scale(0.38f, 0.38f, 0.38f);
            if (useLeftMapLayout) mapTransform.translate(0.585, -1.225, 0.15);
            else mapTransform.translate(-0.955, -1.8, 0.0);
            mapTransform.scale(0.0138125f, 0.0138125f, 0.0138125f);
        }

        boolean hasTerrain = readableMapData != null && readableMapId != null;
        MapBacking backing = hasTerrain ? MapBacking.RECESSED : MapBacking.FLAT;
        float scale = MapBacking.depthScale(distanceSquared);
        submitMapFace(mapQueue, mapTransform, readableMapData == null ? BLANK_MAP_FACE : FILLED_MAP_FACE,
                mapPackedLight, backing, scale, false);
        submitMapFace(mapQueue, mapTransform, BLANK_MAP_FACE, mapPackedLight, backing, scale, true);

        if (hasTerrain) {
            mapClientInstance.gameRenderer.getMapRenderer().render(
                    mapTransform, mapQueue, readableMapId, readableMapData, false, mapPackedLight);
        }
    }

    private static boolean hasMapId(CompoundTag tag) {
        if (tag == null || !tag.contains("map", 99)) return false;
        double id = tag.getDouble("map");
        return Double.isFinite(id) && id >= Integer.MIN_VALUE && id <= Integer.MAX_VALUE && id == Math.rint(id);
    }

    /** Apply the same quaternion to the pose and normal matrices. */
    public static void rotate(PoseStack stack, Quaternionf rotation) {
        PoseStack.Pose pose = stack.last();
        pose.pose().rotate(rotation);
        pose.normal().rotate(rotation);
    }

    private static void submitMapFace(MultiBufferSource mapQueue, PoseStack mapTransform, RenderType mapFaceType,
                                      int mapPackedLight, MapBacking backing, float scale, boolean isReverseMapFace) {
        PoseStack.Pose mapFacePose = mapTransform.last();
        VertexConsumer mapFaceVertices = mapQueue.getBuffer(mapFaceType);
        for (int i = 0; i < backing.size(); i++) {
            MapBacking.Vertex v = backing.vertex(i, isReverseMapFace);
            mapFaceVertices.vertex(mapFacePose.pose(), v.x, v.y, v.scaledZ(scale))
                    .color(-1).uv(v.u, v.v).uv2(mapPackedLight).endVertex();
        }
    }
}
