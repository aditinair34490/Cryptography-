package uk.ac.nottingham.cryptography;

import static uk.ac.nottingham.cryptography.CAST384Utils.*;

/**
 * Implementation of CASTCipher that encrypts and decrypts using the
 * CAST-384 algorithm.
 * <br/>
 * This class is ONE of TWO primary code files in which you can complete
 * your solution to the coursework.
 */
public class CAST384 extends CASTCipher {

    public CAST384() {
        super(192, 384);
    }

    @Override
    public void initialise(byte[] key) {
        if (key == null) {
            throw new IllegalArgumentException("The key cannot be null");
        }
        CASTKeySet scheduleKeys = generateScheduleKeys(12, 4);
        CASTKeySet roundedKeys = generateRoundKeys(scheduleKeys, key, 12, 4);
        super.K = roundedKeys;

    }

    @Override
    public CASTKeySet generateScheduleKeys(int roundCount, int dodecadCount) {
        int totalKey = roundCount * dodecadCount * 12;
        int[] Tm = new int[totalKey];
        int [] Tr = new int[totalKey];
        int cm = 0x5A827999;
        int deltam = 0x6ED9EBA1;
        int cr = 19;
        int deltar = 17;

        for( int i = 0; i <totalKey ; i++){
            Tm[i] = cm;
            cm += deltam;

            Tr[i] = cr;
            cr = (cr + deltar) % 32;

        }
        return new CASTKeySet(Tm, Tr);
    }

    @Override
    public CASTKeySet generateRoundKeys(CASTKeySet T, byte[] key, int roundCount, int dodecadCount) {
        int[] block = new int[12];

        for (int i = 0; i < block.length; i++) {
            if (i * 4 + 3 < key.length) {
                block[i] = ((key[i * 4] & 0xFF) << 24) |
                        ((key[i * 4 + 1] & 0xFF) << 16) |
                        ((key[i * 4 + 2] & 0xFF) << 8) |
                        ((key[i * 4 + 3] & 0xFF));
            } else {
                block[i] = 0;
            }
        }

        int[] Km = new int[roundCount * 6];
        int[] Kr = new int[roundCount * 6];

        int[] Tm = T.getM();
        int[] Tr = T.getR();

        for (int round = 0; round < roundCount; round++) {
            for (int d = 0; d < dodecadCount; d++) {
                int keyOffset = (round * dodecadCount + d) * 12;
                dodecad(block, Tm, Tr, keyOffset);
            }
            //L, J, H, F, D, B
            Km[round * 6 ] = block[11];
            Km[round * 6 + 1] = block[9];
            Km[round * 6 + 2] = block[7];
            Km[round * 6 + 3] = block[5];
            Km[round * 6 + 4] = block[3];
            Km[round * 6 + 5] = block[1];

            // A, C, E, G, I, K
            Kr[round * 6 ] = block[0] & 0x1F;
            Kr[round * 6 + 1] = block[2] & 0x1F;
            Kr[round * 6 + 2] = block[4] & 0x1F;
            Kr[round * 6 + 3] = block[6] & 0x1F;
            Kr[round * 6 + 4] = block[8] & 0x1F;
            Kr[round * 6 + 5] = block[10] & 0x1F;
        }
        return new CASTKeySet(Km, Kr);
    }

    @Override
    public int f1 (int d, int Km, int Kr) {
        int add1 = d + Km;
        int rotate1 = rotatel(add1, Kr);
        int[] result = applyFSBox(rotate1,S1, S2, S3, S4);

        return ((result[0] ^ result[1]) - result[2]) + result[3];
   }

    @Override
    public int f2 (int d, int Km, int Kr) {
        int add2 = d ^ Km;
        int rotate2 = rotatel(add2, Kr);
        int[] result = applyFSBox(rotate2,S1, S2, S3, S4);

        return ((result[0] - result[1]) + result[2]) ^ result[3];

    }

    @Override
    public int f3 (int d, int Km, int Kr) {
        int add3 = Km - d;
        int rotate3 = rotatel(add3, Kr);
        int[] result = applyFSBox(rotate3,S1, S2, S3, S4);

        return ((result[0] + result[1]) ^ result[2]) - result[3];

    }

    @Override
    public int f4 (int d, int Km, int Kr) {
        int add4 = Km - d;
        int rotate4 = rotatel(add4, Kr);
        int[] result = applyFSBox(rotate4,S1, S2, S3, S4);

        return ((result[0] ^ result[1]) + result[2]) - result[3];

    }

    @Override
    public int f5 (int d, int Km, int Kr) {
        int add5 = Km + d;
        int rotate5 = rotatel(add5, Kr);
        int[] result = applyFSBox(rotate5,S1, S2, S3, S4);

        return ((result[0] - result[1]) ^ result[2]) + result[3];
    }

    @Override
    public int f6 (int d, int Km, int Kr) {
        int add6 = Km ^ d;
        int rotate6 = rotatel(add6, Kr);
        int[] result = applyFSBox(rotate6,S1, S2, S3, S4);

        return ((result[0] + result[1]) - result[2]) ^ result[3];
    }

    @Override
    public void dodecad(int[] block, int[] Tm, int[] Tr, int idx) {
        block[10] = block[10] ^ f1(block[11],Tm[idx],Tr[idx]);
        block[9] = block[9] ^ f2(block[10],Tm[idx+1],Tr[idx+1]);
        block[8] = block[8] ^ f3(block[9],Tm[idx+2],Tr[idx+2]);
        block[7] = block[7] ^ f4(block[8],Tm[idx+3],Tr[idx+3]);
        block[6] = block[6] ^ f5(block[7],Tm[idx+4],Tr[idx+4]);
        block[5] = block[5] ^ f6(block[6],Tm[idx+5],Tr[idx+5]);
        block[4] = block[4] ^ f1(block[5],Tm[idx+6],Tr[idx+6]);
        block[3] = block[3] ^ f2(block[4],Tm[idx+7],Tr[idx+7]);
        block[2] = block[2] ^ f3(block[3],Tm[idx+8],Tr[idx+8]);
        block[1] = block[1] ^ f4(block[2],Tm[idx+9],Tr[idx+9]);
        block[0] = block[0] ^ f5(block[1],Tm[idx+10],Tr[idx+10]);
        block[11] = block[11] ^ f6(block[0],Tm[idx+11],Tr[idx+11]);
    }

    @Override
    public void hexad(int[] block, int[] Km, int[] Kr, int idx) {
        block[4] ^= f1(block[5], Km[idx], Kr[idx]); idx++;
        block[3] ^= f2(block[4], Km[idx], Kr[idx]); idx++;
        block[2] ^= f3(block[3], Km[idx], Kr[idx]); idx++;
        block[1] ^= f4(block[2], Km[idx], Kr[idx]); idx++;
        block[0] ^= f5(block[1], Km[idx], Kr[idx]); idx++;
        block[5] ^= f6(block[0], Km[idx], Kr[idx]);
    }

    @Override
    public void hexadInv(int[] block, int[] Km, int[] Kr, int idx) {
        int i = idx + 5;
        block[5] ^= f6(block[0], Km[i], Kr[i]);i--;
        block[0] ^= f5(block[1], Km[i], Kr[i]);i--;
        block[1] ^= f4(block[2], Km[i], Kr[i]);i--;
        block[2] ^= f3(block[3], Km[i], Kr[i]);i--;
        block[3] ^= f2(block[4], Km[i], Kr[i]);i--;
        block[4] ^= f1(block[5], Km[i], Kr[i]);
    }

    @Override
    public void encrypt(byte[] data) {
        int keyBlock [] = new int [6];
        byteArrayToBlock(data, keyBlock);

        for (int j = 0; j < 6; j++){
            hexad(keyBlock, K.getM(), K.getR(),j * 6 );}
        for (int j = 6; j < 12; j++){
            hexadInv(keyBlock, K.getM(), K.getR(),j * 6 );}

        blockToByteArray(keyBlock, data);
    }

    @Override
    public void decrypt(byte[] data) {
        int keyBlock [] = new int [6];

        byteArrayToBlock(data, keyBlock);

        for (int j = 11; j >=6 ; j--){
            hexad(keyBlock, K.getM(), K.getR(),j * 6 );}
        for (int j = 5; j >=0 ; j--){
            hexadInv(keyBlock, K.getM(), K.getR(),j * 6 );}

        blockToByteArray(keyBlock, data);
    }
}
