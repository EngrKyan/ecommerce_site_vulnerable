package com.example.ecommercewebapp.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.math.BigDecimal;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Controller
public class AdminProductController {

    private static final String UPLOAD_DIR = "uploads";
    private static final long MAX_FILE_SIZE_BYTES = 5_000_000L;
    private static final Map<String, String> EXTENSION_TO_MIME = Map.of(
            ".jpg", "image/jpeg",
            ".jpeg", "image/jpeg",
            ".png", "image/png",
            ".gif", "image/gif",
            ".webp", "image/webp"
    );
    private static final Set<String> ALLOWED_URL_SCHEMES = Set.of("http", "https");

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/admin/products/new")
    public String newProductForm() {
        return "admin-product-form";
    }

    @PostMapping("/admin/products/new")
    public String createProduct(@RequestParam String productName,
                                @RequestParam String productPrice,
                                @RequestParam String noOfQuantity,
                                @RequestParam(required = false) String voucherDiscount,
                                @RequestParam(required = false) String expirationDate,
                                @RequestParam(required = false) String imageUrl,
                                @RequestParam(required = false) MultipartFile imageFile,
                                Model model) throws Exception {

        BigDecimal price = new BigDecimal(productPrice.trim());
        Integer quantity = Integer.valueOf(noOfQuantity.trim());
        BigDecimal discount = (voucherDiscount == null || voucherDiscount.isBlank())
                ? BigDecimal.ZERO : new BigDecimal(voucherDiscount.trim());

        String finalImageUrl = sanitizeImageUrl(imageUrl);

        if (imageFile != null && !imageFile.isEmpty()) {
            if (imageFile.getSize() > MAX_FILE_SIZE_BYTES) {
                throw new IllegalArgumentException("Uploaded file exceeds maximum size");
            }

            String originalFilename = imageFile.getOriginalFilename();
            if (originalFilename == null || originalFilename.isBlank()) {
                throw new IllegalArgumentException("Invalid file name");
            }

            // Normalize Windows/Unix separators and take only the file name component
            String normalizedSlashes = originalFilename.replace('\\', '/');
            Path baseNamePath = Paths.get(normalizedSlashes).getFileName();
            if (baseNamePath == null) {
                throw new IllegalArgumentException("Invalid file name");
            }
            String baseName = baseNamePath.toString().toLowerCase(Locale.ROOT);

            String matchedExtension = null;
            for (String ext : EXTENSION_TO_MIME.keySet()) {
                if (baseName.endsWith(ext)) {
                    matchedExtension = ext;
                    break;
                }
            }
            if (matchedExtension == null) {
                throw new IllegalArgumentException("Unsupported image file extension");
            }

            String contentType = imageFile.getContentType();
            String expectedMime = EXTENSION_TO_MIME.get(matchedExtension);
            if (contentType == null || !contentType.toLowerCase(Locale.ROOT).startsWith("image/")
                    || contentType.toLowerCase(Locale.ROOT).contains("svg")) {
                throw new IllegalArgumentException("Invalid image content type");
            }
            if (!contentType.toLowerCase(Locale.ROOT).startsWith(expectedMime)) {
                throw new IllegalArgumentException("File content type does not match extension");
            }

            Path uploadRoot = Paths.get(UPLOAD_DIR).toAbsolutePath().normalize();
            Files.createDirectories(uploadRoot);

            String safeFilename = UUID.randomUUID().toString() + matchedExtension;
            Path target = uploadRoot.resolve(safeFilename).normalize();
            if (!target.startsWith(uploadRoot)) {
                throw new SecurityException("Path traversal attempt blocked");
            }

            imageFile.transferTo(target.toFile());
            finalImageUrl = "/uploads/" + safeFilename;
        }

        LocalDate exp = null;
        if (expirationDate != null && !expirationDate.isBlank()) {
            exp = LocalDate.parse(expirationDate);
        }

        jdbcTemplate.update(
                "INSERT INTO products (id, product_name, expiration_date, voucher_discount, " +
                        "no_of_quantity, product_price, image_url) VALUES (?, ?, ?, ?, ?, ?, ?)",
                UUID.randomUUID(), productName, exp, discount, quantity, price, finalImageUrl);

        return "redirect:/products";
    }

    private String sanitizeImageUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        String trimmed = rawUrl.trim();
        if (trimmed.startsWith("/uploads/")) {
            return trimmed;
        }
        URI uri = URI.create(trimmed);
        String scheme = uri.getScheme();
        if (scheme == null || !ALLOWED_URL_SCHEMES.contains(scheme.toLowerCase(Locale.ROOT)) || uri.getHost() == null) {
            throw new IllegalArgumentException("Invalid image URL");
        }
        return trimmed;
    }
}