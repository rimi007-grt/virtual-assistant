package com.jsecuassist;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.awt.Desktop;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.KeySpec;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public class JSecuAssist {
    private static final String DATA_FOLDER = "data";
    private static final String KEY_FILE = DATA_FOLDER + "/keyfile.bin";
    private static final String NOTES_FILE = DATA_FOLDER + "/notes.txt";
    private static final String STORE_FILE = DATA_FOLDER + "/securestore.txt";
    private static final SecureRandom RAND = new SecureRandom();

    public static void main(String[] args) throws Exception {
        System.out.println("=== J-SecuAssist: Java Console Virtual Assistant ===");

        Files.createDirectories(Paths.get(DATA_FOLDER));
        Scanner sc = new Scanner(System.in);

        System.out.print("Enter Master Password: ");
        String masterPassword = sc.nextLine();

        SecretKey dataKey = loadOrCreateKey(masterPassword.toCharArray());
        System.out.println("Assistant ready. Type 'help' for commands.");

        while (true) {
            System.out.print("> ");
            String input = sc.nextLine().trim();
            if (input.equalsIgnoreCase("exit")) break;
            else if (input.equalsIgnoreCase("help")) showHelp();
            else if (input.equalsIgnoreCase("greet"))
                System.out.println("Hello! I'm J-SecuAssist and running fine.");
            else if (input.equalsIgnoreCase("datetime"))
                System.out.println(ZonedDateTime.now().format(DateTimeFormatter.RFC_1123_DATE_TIME));
            else if (input.startsWith("addnote ")) addNote(input.substring(8));
            else if (input.startsWith("search ")) openSearch(input.substring(7));
            else if (input.startsWith("securestore ")) {
                String[] p = input.split(" ", 3);
                if (p.length < 3) { System.out.println("Usage: securestore <label> <text>"); continue; }
                storeSecure(p[1], p[2], dataKey);
            }
            else if (input.startsWith("secureretrieve ")) {
                String label = input.substring(15).trim();
                retrieveSecure(label, dataKey);
            }
            else System.out.println("Unknown command. Type 'help'.");
        }
        System.out.println("Goodbye!");
    }

    private static void showHelp() {
        System.out.println("Commands:");
        System.out.println("  greet                     - Greet the user");
        System.out.println("  datetime                  - Show system date/time");
        System.out.println("  addnote <msg>             - Save a plain text note");
        System.out.println("  search <query>            - Open Google search");
        System.out.println("  securestore <label> <txt> - Encrypt & store credential");
        System.out.println("  secureretrieve <label>    - Decrypt stored credential");
        System.out.println("  exit                      - Quit program");
    }

    private static void addNote(String msg) throws IOException {
        Files.write(Paths.get(NOTES_FILE),
                (ZonedDateTime.now() + " :: " + msg + System.lineSeparator()).getBytes(StandardCharsets.UTF_8),
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        System.out.println("Note saved.");
    }

    private static void openSearch(String query) {
        String url = "https://www.google.com/search?q=" + query.replace(" ", "+");
        try {
            if (Desktop.isDesktopSupported()) Desktop.getDesktop().browse(new URI(url));
            else System.out.println("URL: " + url);
        } catch (Exception e) { System.out.println("Error: " + e.getMessage()); }
    }

    // --- Crypto helpers (AES-GCM + PBKDF2) ---
    private static SecretKey loadOrCreateKey(char[] masterPwd) throws Exception {
        Path kf = Paths.get(KEY_FILE);
        if (Files.exists(kf)) {
            String[] parts = new String(Files.readAllBytes(kf)).split("::");
            byte[] salt = Base64.getDecoder().decode(parts[0]);
            byte[] iv = Base64.getDecoder().decode(parts[1]);
            byte[] encKey = Base64.getDecoder().decode(parts[2]);
            SecretKey wrapKey = deriveKey(masterPwd, salt);
            return new SecretKeySpec(decryptAES(encKey, wrapKey, iv), "AES");
        } else {
            byte[] salt = randomBytes(16);
            SecretKey dataKey = genAES();
            SecretKey wrapKey = deriveKey(masterPwd, salt);
            byte[] iv = randomBytes(12);
            byte[] enc = encryptAES(dataKey.getEncoded(), wrapKey, iv);
            Files.write(kf, (b64(salt) + "::" + b64(iv) + "::" + b64(enc)).getBytes());
            return dataKey;
        }
    }

    private static SecretKey genAES() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g.generateKey();
    }

    private static SecretKey deriveKey(char[] pwd, byte[] salt) throws Exception {
        KeySpec spec = new PBEKeySpec(pwd, salt, 200_000, 256);
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return new SecretKeySpec(f.generateSecret(spec).getEncoded(), "AES");
    }

    private static byte[] encryptAES(byte[] data, SecretKey key, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return concat(iv, c.doFinal(data));
    }

    private static byte[] decryptAES(byte[] data, SecretKey key, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c.doFinal(data);
    }

    private static void storeSecure(String label, String text, SecretKey key) throws Exception {
        byte[] iv = randomBytes(12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] enc = c.doFinal(text.getBytes(StandardCharsets.UTF_8));
        Files.write(Paths.get(STORE_FILE),
                (label + "::" + b64(iv) + "::" + b64(enc) + System.lineSeparator()).getBytes(),
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        System.out.println("Stored securely as label: " + label);
    }

    private static void retrieveSecure(String label, SecretKey key) throws Exception {
        if (!Files.exists(Paths.get(STORE_FILE))) { System.out.println("No secure data found."); return; }
        List<String> lines = Files.readAllLines(Paths.get(STORE_FILE));
        for (String l : lines) {
            if (l.startsWith(label + "::")) {
                String[] p = l.split("::");
                byte[] iv = Base64.getDecoder().decode(p[1]);
                byte[] enc = Base64.getDecoder().decode(p[2]);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
                String plain = new String(c.doFinal(enc), StandardCharsets.UTF_8);
                System.out.println("Decrypted [" + label + "]: " + plain);
                return;
            }
        }
        System.out.println("Label not found.");
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static byte[] randomBytes(int n) { byte[] b = new byte[n]; RAND.nextBytes(b); return b; }
    private static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }
}
