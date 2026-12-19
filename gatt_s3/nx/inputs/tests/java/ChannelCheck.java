// SPDX-License-Identifier: AGPL-3.0-only
// Test-only adapter to the unmodified Android release's bundled Java provider.
import com.bitchat.android.noise.southernstorm.protocol.HandshakeState;
import com.bitchat.android.noise.southernstorm.protocol.CipherStatePair;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.security.MessageDigest;
import java.util.Arrays;

public final class ChannelCheck {
    private static void require(boolean value) {
        if (!value) throw new IllegalStateException();
    }

    private static byte[] read(DataInputStream input, int length) throws Exception {
        byte[] bytes = new byte[length];
        input.readFully(bytes);
        return bytes;
    }

    private static void write(DataOutputStream output, byte[] bytes) throws Exception {
        output.write(bytes);
        output.flush();
    }

    private static byte[] expected(int counter, int length, byte marker) {
        byte[] bytes = new byte[9 + length];
        bytes[0] = 1;
        bytes[1] = 0;
        bytes[2] = 4;
        for (int j = 6; j >= 3; --j, counter /= 10) bytes[j] = (byte)('0' + counter % 10);
        bytes[7] = 1;
        bytes[8] = (byte)length;
        Arrays.fill(bytes, 9, bytes.length, marker);
        return bytes;
    }

    private static void exchange(String peer, boolean initiator) throws Exception {
        HandshakeState hs = new HandshakeState("Noise_XX_25519_ChaChaPoly_SHA256",
                initiator ? HandshakeState.INITIATOR : HandshakeState.RESPONDER);
        CipherStatePair split = null;
        Process process = new ProcessBuilder(peer, initiator ? "R" : "I")
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try (DataInputStream input = new DataInputStream(process.getInputStream());
             DataOutputStream output = new DataOutputStream(process.getOutputStream())) {
            hs.getLocalKeyPair().generateKeyPair();
            byte[] pk = new byte[32];
            hs.getLocalKeyPair().getPublicKey(pk, 0);
            write(output, pk);
            byte[] remote = read(input, 32);
            hs.start();
            for (int size : new int[]{32,96,64}) {
                if (hs.getAction() == HandshakeState.WRITE_MESSAGE) {
                    byte[] flight = new byte[size];
                    require(hs.writeMessage(flight, 0, null, 0, 0) == size);
                    write(output, flight);
                } else {
                    require(hs.getAction() == HandshakeState.READ_MESSAGE);
                    require(hs.readMessage(read(input, size), 0, size, new byte[96], 0) == 0);
                }
            }
            require(hs.getAction() == HandshakeState.SPLIT);
            hs.getRemotePublicKey().getPublicKey(pk, 0);
            require(MessageDigest.isEqual(pk, remote));
            split = hs.split();
            require(MessageDigest.isEqual(hs.getHandshakeHash(), read(input, 32)));
            Arrays.fill(remote, (byte)0);
            Arrays.fill(pk, (byte)0);
            for (int c = 0; c < 260; ++c) {
                int length = 1 + c % 255;
                byte[] plain = new byte[length + 9];
                byte[] data = read(input, plain.length + 20);
                long nonce = 0;
                for (int i = 0; i < 4; ++i) nonce = (nonce << 8) | (data[i] & 255);
                require(nonce == c);
                split.getReceiver().setNonce(nonce);
                require(split.getReceiver().decryptWithAd(null, data, 4, plain, 0, data.length - 4)
                        == plain.length);
                require(MessageDigest.isEqual(plain, expected(c, length, (byte)'C')));
                Arrays.fill(plain, (byte)0);
                byte[] answer = expected(c, length, (byte)'J');
                Arrays.fill(data, (byte)0);
                for (int i = 0; i < 4; ++i) data[3 - i] = (byte)(c >>> (8 * i));
                split.getSender().setNonce(c);
                require(split.getSender().encryptWithAd(null, answer, 0, data, 4, answer.length)
                        == data.length - 4);
                write(output, data);
                Arrays.fill(answer, (byte)0);
                Arrays.fill(data, (byte)0);
            }
            require(process.waitFor() == 0);
        } finally {
            if (split != null) split.destroy();
            hs.destroy();
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    public static void main(String[] args) {
        try {
            require(args.length == 1);
            exchange(args[0], true);
            exchange(args[0], false);
            System.out.println("android-provider: roles=2 handshakes=2 matched_hashes=2 C_to_Java=520 Java_to_C=520 rejected_replays=520");
        } catch (Exception failure) {
            System.err.println("android-provider: failed");
            System.exit(1);
        }
    }
}
