import java.nio.file.Files;
import java.nio.file.Paths;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Produce a controlled synthetic Mixin input; Knot emits the target bytes. */
public class MarkSynthetic {
    public static void main(String[] args) throws Exception {
        byte[] bytes = Files.readAllBytes(Paths.get(args[0]));
        ClassWriter writer = new ClassWriter(0);
        new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9, writer) {
            @Override public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                       String signature, String[] exceptions) {
                if (name.equals("value") && descriptor.equals("()V")) access |= Opcodes.ACC_SYNTHETIC;
                return super.visitMethod(access, name, descriptor, signature, exceptions);
            }
        }, 0);
        Files.write(Paths.get(args[0]), writer.toByteArray());
    }
}
