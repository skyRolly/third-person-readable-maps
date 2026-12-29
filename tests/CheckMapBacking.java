package tech.rolly.thirdpersonreadablemaps;

public final class CheckMapBacking {
    private static void require(boolean ok, String detail) {
        if (!ok) throw new AssertionError(detail);
    }

    private static void check(MapBacking face, boolean filled) {
        require(face.size() == (filled ? 20 : 4), "unexpected quad count");
        float twiceArea = 0;
        for (int i = 0; i < face.size(); i += 4) {
            float quad = 0;
            for (int j = 0; j < 4; j++) {
                MapBacking.Vertex v = face.vertex(i + j, false);
                MapBacking.Vertex next = face.vertex(i + (j + 1) % 4, false);
                require(v == face.vertex(i + 3 - j, true), "front and back must coincide");
                require(v.u == (v.x + 7) / 142 && v.v == (v.y + 7) / 142, "UV drift");
                boolean outer = (v.x == -7 || v.x == 135) && (v.y == -7 || v.y == 135);
                boolean inner = (v.x == -2 || v.x == 130) && (v.y == -2 || v.y == 130);
                if (outer) {
                    require(v.z == 0 && (!filled || i != 0), "original outline");
                } else {
                    require(filled && inner && v.z == 1, "terrain needs depth clearance");
                }
                quad += v.x * next.y - next.x * v.y;
            }
            require(quad < 0, "front winding");
            if (filled && i == 0) require(quad == -2 * 132 * 132, "cover the terrain");
            if (filled && i > 0) {
                int edge = i / 4 - 1;
                int after = (edge + 1) % 4;
                require(face.vertex(i, false) == MapBacking.FLAT.vertex(edge, false)
                        && face.vertex(i + 1, false) == MapBacking.FLAT.vertex(after, false)
                        && face.vertex(i + 2, false) == face.vertex(after, false)
                        && face.vertex(i + 3, false) == face.vertex(edge, false), "open border");
            }
            twiceArea += quad;
        }
        require(twiceArea == -2 * 142 * 142, "cover the backing exactly");
    }

    public static void main(String[] args) {
        check(MapBacking.FLAT, false);
        check(MapBacking.RECESSED, true);
    }
}
