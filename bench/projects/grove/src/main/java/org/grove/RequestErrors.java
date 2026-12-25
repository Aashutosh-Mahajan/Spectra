package org.grove;

import java.util.NoSuchElementException;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class RequestErrors {
    @ResponseStatus(HttpStatus.NOT_FOUND)
    @ExceptionHandler(NoSuchElementException.class)
    public Problem missing() {
        return new Problem("missing", "The requested record is unavailable.");
    }

    @ResponseStatus(HttpStatus.BAD_REQUEST)
    @ExceptionHandler({IllegalArgumentException.class, ArithmeticException.class})
    public Problem invalid() {
        return new Problem("invalid", "Check the values in your request.");
    }

    @ResponseStatus(HttpStatus.CONFLICT)
    @ExceptionHandler(IllegalStateException.class)
    public Problem conflict() {
        return new Problem("conflict", "Refresh your view and try again.");
    }

    public record Problem(String code, String message) {}
}
