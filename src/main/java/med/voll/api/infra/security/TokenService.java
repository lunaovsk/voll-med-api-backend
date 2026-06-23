package med.voll.api.infra.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneId;
import java.util.stream.Collectors;

@Service
public class TokenService {

    @Autowired
    private JwtEncoder encoder;

    public Instant expirationToken() {
        return Instant.now()
                .atZone(ZoneId.of("America/Sao_Paulo"))
                .plusHours(1)
                .toInstant();
    }

    public String generateToken(Authentication authentication) {
        String scopes = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(" "));

        String role = ((UserAuthenticated) authentication.getPrincipal()).getRole();

        var claims = JwtClaimsSet.builder()
                .issuer("vollmed-api")
                .issuedAt(Instant.now())
                .expiresAt(expirationToken())
                .subject(authentication.getName())
                .claim("scope", scopes)
                .claim("role", role)
                .build();

        JwsHeader jwsHeader = JwsHeader.with(MacAlgorithm.HS256).build();
        return encoder.encode(JwtEncoderParameters.from(jwsHeader, claims))
                .getTokenValue();
    }
}