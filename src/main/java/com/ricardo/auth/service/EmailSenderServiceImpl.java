package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.EmailSenderService;
import com.ricardo.auth.helper.LogSanitizer;
import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.util.StringUtils;


/**
 * The type Email sender service.
 */
@AllArgsConstructor
@Slf4j
public class EmailSenderServiceImpl implements EmailSenderService {

    private final JavaMailSender mailSender;
    private final AuthProperties authProperties;

    @Override
    public boolean sendEmail(String to, String subject, String body) {
        try {
            if (to == null || to.isBlank()) {
                log.warn("Recipient email address is null or empty.");
                return false;
            }

            if (subject == null || subject.isBlank()) {
                log.warn("Email subject is null or empty.");
                return false;
            }

            if (body == null || body.isBlank()) {
                log.warn("Email body is null or empty.");
                return false;
            }

            var emailCfg = authProperties.getEmail();
            if (emailCfg == null || !StringUtils.hasText(emailCfg.getFromAddress())) {
                log.warn("Sender email address is not configured.");
                return false;
            }

            String fromAddress = emailCfg.getFromAddress().trim();
            if (containsHeaderInjection(to) || containsHeaderInjection(subject) || containsHeaderInjection(fromAddress)) {
                log.warn("Rejected email send attempt due to invalid header characters.");
                return false;
            }

            log.info("Sending email to: {}, subject: {}", maskEmail(to), LogSanitizer.sanitize(subject));

            SimpleMailMessage message = new SimpleMailMessage();
            message.setTo(to.trim());
            message.setSubject(subject);
            message.setText(body);
            message.setFrom(fromAddress);

            mailSender.send(message);
            log.info("Email sent successfully to: {}", maskEmail(to));
            return true;
        } catch (Exception e) {
            log.error("Failed to send email to: {}, error: {}", maskEmail(to), LogSanitizer.sanitize(e.getMessage()), e);
            return false;
        }
    }

    private static boolean containsHeaderInjection(String value) {
        return value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\0') >= 0;
    }

    private static String maskEmail(String email) {
        if (email == null) {
            return "null";
        }
        String sanitized = LogSanitizer.sanitize(email);
        int at = sanitized.indexOf('@');
        if (at <= 1) {
            return "***";
        }
        return sanitized.charAt(0) + "***" + sanitized.substring(at);
    }
}
