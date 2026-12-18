"""Exception-table offsets must point to actual instruction boundaries."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import jvm_linkage


def first_handler(data):
    r = jvm_linkage.Reader(data);r.u4();r.u2();r.u2();count=r.u2();names={};index=1
    while index < count:
        tag=r.u1()
        if tag==1:names[index]=r.read(r.u2()).decode('utf-8')
        elif tag in (3,4,9,10,11,12,17,18):r.read(4)
        elif tag in (5,6):r.read(8);index+=1
        elif tag in (7,8,16,19,20):r.read(2)
        elif tag==15:r.read(3)
        else:raise AssertionError('unexpected fixture constant')
        index+=1
    r.read(6);r.read(r.u2()*2)
    for kind in ('field','method'):
        for _ in range(r.u2()):
            r.read(6)
            for _ in range(r.u2()):
                name=names[r.u2()];size=r.u4();payload_offset=r.buf.tell();payload=r.read(size)
                if kind=='method' and name=='Code':
                    c=jvm_linkage.Reader(payload);c.u2();c.u2();code=c.read(c.u4());handlers=c.u2()
                    if handlers:
                        return payload_offset+c.buf.tell(), code
    raise AssertionError('fixture has no exception handler')


class ExceptionHandlerOffsetTests(unittest.TestCase):
    def test_interior_offsets_are_rejected_by_reader_and_jvm(self):
        javac,java=java_toolchain.which('javac'),java_toolchain.which('java')
        if not javac or not java:self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'Fixture.java'
            source.write_text('public class Fixture { static int count; static int work(int x) { '
                              'try { return x + 1000; } finally { count++; } } '
                              'public static void main(String[] args) { work(1); } }',encoding='utf-8')
            subprocess.run([javac,'--release','8','-d',str(root),str(source)],check=True,capture_output=True)
            path=root/'Fixture.class';original=path.read_bytes();table,code=first_handler(original)
            self.assertEqual(jvm_linkage.parse(original)['exception_types'], [])
            subprocess.run([java,'-Xverify:all','-cp',str(root),'Fixture'],check=True,capture_output=True)
            start,end,handler,_=struct.unpack_from('>HHHH',original,table)
            offset=0;inside=[]
            for _,operands in jvm_linkage.instructions(code):
                if operands:inside.append(offset+1)
                offset+=1+len(operands)
            middle=next(pos for pos in inside if start < pos < end)
            for field in (0,2,4):
                with self.subTest(field=field):
                    changed=bytearray(original);struct.pack_into('>H',changed,table+field,middle)
                    with self.assertRaisesRegex(ValueError,'invalid exception handler boundary'):
                        jvm_linkage.parse(bytes(changed))
                    path.write_bytes(changed)
                    result=subprocess.run([java,'-Xverify:all','-cp',str(root),'Fixture'],capture_output=True,text=True)
                    self.assertNotEqual(result.returncode,0)
                    self.assertRegex(result.stderr,'VerifyError|ClassFormatError')


if __name__=='__main__':unittest.main()
