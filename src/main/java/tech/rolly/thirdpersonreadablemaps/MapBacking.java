package tech.rolly.thirdpersonreadablemaps;

/** Shared geometry for the two sides of a held map. */
final class MapBacking {
    static final class Vertex {
        final float x, y, z, u, v;

        private Vertex(float x, float y, float z) {
            this.x = x;
            this.y = y;
            this.z = z;
            this.u = (x + 7f) / 142f;
            this.v = (y + 7f) / 142f;
        }
    }

    static final MapBacking FLAT;
    static final MapBacking RECESSED;

    static {
        Vertex bottomLeft = new Vertex(-7, 135, 0);
        Vertex bottomRight = new Vertex(135, 135, 0);
        Vertex topRight = new Vertex(135, -7, 0);
        Vertex topLeft = new Vertex(-7, -7, 0);
        FLAT = new MapBacking(bottomLeft, bottomRight, topRight, topLeft);

        // Vanilla draws terrain at z = -0.01. Leave one map pixel of depth
        // behind it to avoid ties when the player is viewed at a distance.
        // Slope only the outer five pixels so the outline stays in place
        // even when the map is seen edge-on.
        Vertex innerBL = new Vertex(-2, 130, 1);
        Vertex innerBR = new Vertex(130, 130, 1);
        Vertex innerTR = new Vertex(130, -2, 1);
        Vertex innerTL = new Vertex(-2, -2, 1);
        RECESSED = new MapBacking(
                innerBL, innerBR, innerTR, innerTL,
                bottomLeft, bottomRight, innerBR, innerBL,
                bottomRight, topRight, innerTR, innerBR,
                topRight, topLeft, innerTL, innerTR,
                topLeft, bottomLeft, innerBL, innerTL);
    }

    private final Vertex[] vertices;

    private MapBacking(Vertex... vertices) {
        this.vertices = vertices;
    }

    int size() {
        return vertices.length;
    }

    Vertex vertex(int index, boolean reverse) {
        // Reverse the winding of each quad without changing its UVs.
        int start = index - index % 4;
        return vertices[reverse ? start + 3 - index % 4 : index];
    }
}
