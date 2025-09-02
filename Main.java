package uk.ac.nottingham.cryptography;

import java.util.Arrays;

public class Main {

    /**
     * Entry point when this program is run directly. Not used within
     * the coursework, but is available for those who would like to
     * test or debug themselves. Nothing in this file will be marked.
     *
     * @param args Command line arguments - not used in this coursework
     */
    public static void main(String[] args) {
        CASTCipher c384 = new CAST384();
        byte[] key = new byte[48];

        Arrays.fill(key, (byte) 0x00);
        c384.initialise(key);

        byte[] block = new byte[24];
        Arrays.fill(block, (byte) 0x00);

        System.out.println("Original :    " + Arrays.toString(block));

        c384.encrypt(block);
        System.out.println("Encrypted :   " + Arrays.toString(block));

        c384.decrypt(block);
        System.out.println("Decrypted :   " + Arrays.toString(block));


    }
}
