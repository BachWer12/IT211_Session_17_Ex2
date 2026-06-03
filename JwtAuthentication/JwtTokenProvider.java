package org.example.ex2.JwtAuthentication;


import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;

@Component
public class JwtTokenProvider {

    private final String SECRET_KEY = "Rikkei";

    private SecretKey getSigningKey() {

        return Keys.hmacShaKeyFor(SECRET_KEY.getBytes());

    }

    public String getUsernameFromJWT(String token) {

        Claims claims = Jwts.parserBuilder()

                .setSigningKey(getSigningKey())

                .build()

                .parseClaimsJws(token)

                .getBody();

        return claims.getSubject();

    }

    public boolean validateToken(String token,

                                 UserDetails userDetails) {

        String username = getUsernameFromJWT(token);

        Claims claims = Jwts.parserBuilder()

                .setSigningKey(getSigningKey())

                .build()

                .parseClaimsJws(token)

                .getBody();

        Date expiration = claims.getExpiration();

        return username.equals(userDetails.getUsername())

                && expiration.after(new Date());

    }

}