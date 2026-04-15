package publicSaaSEncrypt;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

public class Main {
  public static void main(String[] args) {
    // ApiKey 복호화
    String decryptKeyWithSalt = 
    		decryptApiKeyWithSalt("kpUD3PaaOlEr1XlNNNuV5A==:1546901830179795GbAIxMXbSlcR+GRl1dpmkFHUzRsJYimQHU8Rh+tOCsxrqHehiC1BZIntaOLnxKsH", 
    							"66060d8c-73b4-40aa-b1b8-4956fc992773"); //현 LDAP 키값.
    System.out.println("솔트 방식 복호화 결과: " + decryptKeyWithSalt);
  }

  // 암호화된 데이터 복호화
  public static String decryptApiKeyWithSalt(String apiKey, String secretKey) {
    String ALGORITHM = "AES/CBC/PKCS5Padding";
    try {
      // 데이터 파싱 (솔트:IV암호화데이터 형식)
      String[] parts = apiKey.split(":", 2);
      String saltBase64 = parts[0];
      String ivAndEncryptedData = parts[1];

      // 솔트 디코딩
      byte[] salt = Base64.getDecoder().decode(saltBase64);

      // IV 추출
      String iv = ivAndEncryptedData.substring(0, 16);
      String encryptedDataBase64 = ivAndEncryptedData.substring(16);

      // 솔트를 사용하여 키 생성
      Key secretKeySpec = createKeySpecFromKeyWithSalt(secretKey, salt);

      // 복호화
      Cipher cipher = Cipher.getInstance(ALGORITHM);
      cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, new IvParameterSpec(iv.getBytes(StandardCharsets.UTF_8)));
      byte[] decryptedData = cipher.doFinal(Base64.getDecoder().decode(encryptedDataBase64));

      return new String(decryptedData, StandardCharsets.UTF_8);
    } catch (Exception e) {
      throw new RuntimeException("Decryption with salt failed: " + e.getMessage(), e);
    }
  }

  //  키 생성 메서드
  private static Key createKeySpecFromKeyWithSalt(String customKey, byte[] salt) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");

      // 비밀키와 솔트를 결합하여 해시 생성
      byte[] combinedBytes = new byte[customKey.getBytes(StandardCharsets.UTF_8).length + salt.length];
      System.arraycopy(customKey.getBytes(StandardCharsets.UTF_8), 0, combinedBytes, 0, customKey.getBytes(StandardCharsets.UTF_8).length);
      System.arraycopy(salt, 0, combinedBytes, customKey.getBytes(StandardCharsets.UTF_8).length, salt.length);

      byte[] hashBytes = digest.digest(combinedBytes);

      return new SecretKeySpec(hashBytes, "AES");
    } catch (NoSuchAlgorithmException e) {
      throw new RuntimeException("Key creation with salt failed: " + e.getMessage(), e);
    }
  }
}