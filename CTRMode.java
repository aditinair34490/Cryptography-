package uk.ac.nottingham.cryptography;


/**
 * Implementation of CipherMode that performs encryption and decryption
 * using Counter mode (CTR) with an underlying Cipher.
 * <br/>
 * This class is TWO of TWO primary code files in which you can complete
 * your solution to the coursework.
 */
public class CTRMode extends CipherMode {
    private Cipher cipher;
    private byte[] counter;
    private final byte[] ctrkeystreamBuffer = new byte[24];
    private byte[] ctrNonce;
    private int keystreamUsed = 24;

    public CTRMode() {
        super();
    }

    @Override
    public void initialise(Cipher cipher, byte[] key, byte[] nonce) {
        if (cipher == null) {
            throw new IllegalArgumentException("Cipher cannot be null");
        }
        if (key == null) {
            throw new IllegalArgumentException("Key cannot be null");
        }

        if (nonce.length != 16) {
            throw new IllegalArgumentException("Nonce must be of 16 bytes");
        }

        this.cipher = cipher;
        this.cipher.initialise(key);
        this.ctrNonce = nonce;

        this.counter = new byte[24];
        System.arraycopy(nonce, 0, this.counter, 0, 16);
        this.keystreamUsed = 24;
    }

    @Override
    public void encrypt(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Data cannot be null");
        }
        int dataPosition = 0;
        byte[] keyStream = new byte[24];

        while (dataPosition < data.length) {
            if (keystreamUsed >= 24) {
                System.arraycopy(counter, 0, ctrkeystreamBuffer, 0, 24);
                cipher.encrypt(ctrkeystreamBuffer);
                updateCounter();
                keystreamUsed = 0;
            }

            int bytesLeftInKeystream = 24 - keystreamUsed;
            int bytesToProcess = Math.min(data.length - dataPosition, bytesLeftInKeystream);
            if (bytesToProcess >= 0)
                System.arraycopy(ctrkeystreamBuffer, keystreamUsed, keyStream, 0, bytesToProcess);
            for (int i = 0; i < bytesToProcess; i++) {
                data[dataPosition + i] ^= keyStream[i];
            }

            keystreamUsed += bytesToProcess;
            dataPosition += bytesToProcess;
        }


    }

    @Override
    public void decrypt(byte[] data) {
        encrypt(data);
    }

    @Override
    public void seek(byte[] counter) {
        System.arraycopy(ctrNonce, 0, this.counter, 0, 16);
        long value = 0;
        for (byte b : counter) {
            value = (value << 8) | (b & 0xFF);
        }
        for (int i = 23; i >= 16; i--) {
            this.counter[i] = (byte) (value & 0xFF);
            value >>= 8;
        }
        this.keystreamUsed = 24;
    }
    private void updateCounter() {
        for (int i = 23; i >= 16; i--) {
            counter[i]++;
            if (counter[i] != 0)
                break;
        }
    }
}
