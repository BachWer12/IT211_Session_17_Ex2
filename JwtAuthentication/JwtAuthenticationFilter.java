package org.example.ex2.JwtAuthentication;


import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;

@Component
public class JwtAuthenticationFilter {

    private static final Logger logger =

            LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    @Autowired
    private JwtTokenProvider tokenProvider;

    @Autowired
    private UserDetailsService userDetailsService;
    @Override


    protected void doFilterInternal(HttpServletRequest request,

                                    HttpServletResponse response,

                                    FilterChain filterChain)

            throws ServletException, IOException {

        try {

            String jwt = getJwtFromRequest(request);

            if (StringUtils.hasText(jwt)) {

                // Bước 1: Lấy username từ JWT

                String username = tokenProvider.getUsernameFromJWT(jwt);

                // Bước 2: Load UserDetails

                UserDetails userDetails =

                        userDetailsService.loadUserByUsername(username);

                // Bước 3: Validate token với UserDetails

                if (tokenProvider.validateToken(jwt, userDetails)) {

                    UsernamePasswordAuthenticationToken authentication =

                            new UsernamePasswordAuthenticationToken(

                                    userDetails,

                                    null,

                                    userDetails.getAuthorities()

                            );

                    authentication.setDetails(

                            new WebAuthenticationDetailsSource()

                                    .buildDetails(request)

                    );

                    // Bước 4: Thiết lập Security Context

                    SecurityContextHolder.getContext()

                            .setAuthentication(authentication);

                }

            }

        } catch (Exception ex) {

            logger.error(

                    "Could not set user authentication in security context",

                    ex

            );

        }

        filterChain.doFilter(request, response);

    }

    private String getJwtFromRequest(HttpServletRequest request) {

        String bearerToken = request.getHeader("Authorization");

        if (StringUtils.hasText(bearerToken)

                && bearerToken.startsWith("Bearer ")) {

            return bearerToken.substring(7);

        }

        return null;

    }

}