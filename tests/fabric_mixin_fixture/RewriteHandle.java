import java.nio.file.Files;
import java.nio.file.Paths;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Exercise a precompiled class-owned handle as well as the interface call. */
public class RewriteHandle {
    public static void main(String[] args) throws Exception {
        byte[] bytes = Files.readAllBytes(Paths.get(args[0]));
        ClassWriter writer = new ClassWriter(0);
        final int[] changed = {0};
        new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9, writer) {
            @Override public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                       String signature, String[] exceptions) {
                return new MethodVisitor(Opcodes.ASM9, super.visitMethod(access, name, descriptor, signature, exceptions)) {
                    @Override public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrap,
                                                                  Object... arguments) {
                        for (int i = 0; i < arguments.length; i++) {
                            if (arguments[i] instanceof Handle) {
                                Handle handle = (Handle) arguments[i];
                                if (handle.getOwner().equals("game/Face") && handle.getName().equals("value")
                                        && handle.getDesc().equals("()V")) {
                                    arguments[i] = new Handle(Opcodes.H_INVOKEVIRTUAL, "game/Child", "value", "()V", false);
                                    changed[0]++;
                                }
                            }
                        }
                        super.visitInvokeDynamicInsn(name, descriptor, bootstrap, arguments);
                    }
                };
            }
        }, 0);
        if (changed[0] != 1) throw new IllegalStateException("expected one interface-owned handle");
        Files.write(Paths.get(args[0]), writer.toByteArray());
    }
}
