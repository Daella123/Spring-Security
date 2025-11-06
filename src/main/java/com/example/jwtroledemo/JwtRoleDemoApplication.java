package com.example.jwtroledemo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point of the Spring Boot application.  When run with JDK 21 this
 * application will start an embedded Tomcat server, configure the
 * security filter chain and expose the REST endpoints defined in the
 * controllers.
 */
@SpringBootApplication
public class JwtRoleDemoApplication {

    public static void main(String[] args) {
        SpringApplication.run(JwtRoleDemoApplication.class, args);
    }
}