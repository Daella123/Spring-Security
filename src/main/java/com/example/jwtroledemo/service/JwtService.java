package com.example.jwtroledemo.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;


@Service
public class JwtService {


    private static final String SECRET_KEY = "changeit-secret-key-please-change";

    private final ObjectMapper objectMapper = new ObjectMapper();


    public String generateToken(Authentication authentication) {
        long nowMillis = System.currentTimeMillis();
        long expiryMillis = nowMillis + 3600_000; // 1 hour

        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", authentication.getName());
        // Collect the authorities into a list of strings
        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());
        claims.put("roles", roles);
        // Standard JWT issued‑at and expiry times expressed in seconds
        claims.put("iat", nowMillis / 1000);
        claims.put("exp", expiryMillis / 1000);

        try {
            // Header specifying HMAC with SHA‑256
            Map<String, String> header = Map.of(
                    "alg", "HS256",
                    "typ", "JWT"
            );
            String headerJson = objectMapper.writeValueAsString(header);
            String payloadJson = objectMapper.writeValueAsString(claims);
            String encodedHeader = base64UrlEncode(headerJson.getBytes(StandardCharsets.UTF_8));
            String encodedPayload = base64UrlEncode(payloadJson.getBytes(StandardCharsets.UTF_8));
            String signature = hmacSha256(encodedHeader + "." + encodedPayload, SECRET_KEY);
            return encodedHeader + "." + encodedPayload + "." + signature;
        } catch (JsonProcessingException e) {
            throw new RuntimeException("Failed to generate JWT", e);
        }
    }


    public UsernamePasswordAuthenticationToken parseToken(String token) {
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            throw new RuntimeException("Invalid JWT structure");
        }
        String header = parts[0];
        String payload = parts[1];
        String signature = parts[2];

        // Verify the signature
        String expectedSignature = hmacSha256(header + "." + payload, SECRET_KEY);
        if (!expectedSignature.equals(signature)) {
            throw new RuntimeException("Invalid JWT signature");
        }

        try {
            String json = new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8);
            Map<String, Object> claims = objectMapper.readValue(json, new TypeReference<>() {});
            long exp = ((Number) claims.get("exp")).longValue();
            long now = System.currentTimeMillis() / 1000;
            if (now > exp) {
                throw new RuntimeException("JWT expired");
            }
            String username = (String) claims.get("sub");
            @SuppressWarnings("unchecked")
            List<String> roleStrings = (List<String>) claims.get("roles");
            List<GrantedAuthority> authorities = roleStrings.stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(Collectors.toList());
            return new UsernamePasswordAuthenticationToken(username, null, authorities);
        } catch (IOException e) {
            throw new RuntimeException("Failed to parse JWT payload", e);
        }
    }


    private String hmacSha256(String data, String secret) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            SecretKeySpec keySpec = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
            mac.init(keySpec);
            byte[] hmac = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return base64UrlEncode(hmac);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new RuntimeException("Failed to compute HMAC", e);
        }
    }


    private String base64UrlEncode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
}