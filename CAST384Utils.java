package uk.ac.nottingham.cryptography;

public class CAST384Utils {
    private CAST384Utils() {
    }

    public static int rotatel(int x, int n) {
        return (x << n) | (x >>> (32 - n));
    }

    public static int byteRotate(int x, int n) {
        int shift = x >>> n;
        return shift & 0xFF;
    }

    public static int[] applyFSBox(int value, int[] S1, int[] S2, int[] S3, int[] S4) {
        int f1 = byteRotate(value, 24);
        int f2 = byteRotate(value, 16);
        int f3 = byteRotate(value, 8);
        int f4 = byteRotate(value, 0);

        int s1 = S1[f1];
        int s2 = S2[f2];
        int s3 = S3[f3];
        int s4 = S4[f4];

        return new int[]{s1, s2, s3, s4};
    }

    public static void blockToByteArray(int[] block, byte[] data) {
        for (int i = 0; i < 6; i++) {
            data[i * 4] = (byte) (block[i] >>> 24);
            data[i * 4 + 1] = (byte) (block[i] >>> 16);
            data[i * 4 + 2] = (byte) (block[i] >>> 8);
            data[i * 4 + 3] = (byte) (block[i]);
        }
    }

    public static void byteArrayToBlock(byte[] data, int[] block) {
        for (int i = 0; i < 6; i++) {
            block[i] = ((data[i * 4] & 0xFF) << 24) |
                    ((data[i * 4 + 1] & 0xFF) << 16) |
                    ((data[i * 4 + 2] & 0xFF) << 8) |
                    ((data[i * 4 + 3] & 0xFF));
        }
    }
}
