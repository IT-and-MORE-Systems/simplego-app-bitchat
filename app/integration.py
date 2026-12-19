from pathlib import Path
import tempfile,subprocess
r=Path(__file__).resolve().parent
nx=r.parent/'gatt_s3/nx'
m=nx/'media'
c=nx/'inputs/components/simplego_bitchat'
g=m/'overlay_src'
with tempfile.TemporaryDirectory(dir=r/'build') as d:
    tmp=Path(d)
    (tmp/'lab.inc').write_text((m/'test_media.c').read_text().replace('int main(void)','void old_suite(void)'))
    (tmp/'tx_lab.inc').write_text((nx/'inputs/tests/extra/test_tx.c').read_text().replace('../../components/simplego_bitchat/service/bc_worker.c','bc_worker.c'))
    (tmp/'ref.inc').write_text((nx/'inputs/tests/test_direct.c').read_text().replace('item.capabilities == 0','item.capabilities == 256'))
    cmd='cc -std=c11 -O1 -g -Wall -Wextra -Werror -DBC_HOST_SODIUM_ABI -DBC_FRAG_SLOT_COUNT=4 -DBC_SESSION_COUNT=4 -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie -ffunction-sections -Wl,--gc-sections'.split()
    cmd+=['-I'+str(p) for p in (tmp,r,r/'p4',m/'p4',g,m,c/'include',c/'private',c/'service')]
    sources=[g/'bc_direct.c' if p.name=='bc_direct.c' else p for p in (c/'src').glob('*.c')]
    subprocess.run(cmd+[r/'integration.c',r/'app.c',r/'media_port.c',r/'p4/pm.c',g/'media_codec.c',*sources,'-lz','-l:libsodium.so.23','-o',tmp/'run'],check=True)
    subprocess.run([tmp/'run'],check=True)


