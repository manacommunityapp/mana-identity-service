package com.manacommunity.identity.exception;

import com.manacommunity.common.exception.ManaCommunityException;
import org.springframework.http.HttpStatus;

public class UnauthorizedActionException extends ManaCommunityException {
    public UnauthorizedActionException(String message) {
        super(message, HttpStatus.FORBIDDEN, "UNAUTHORIZED_ACTION");
    }

    public UnauthorizedActionException(String message, Throwable cause) {
        super(message, HttpStatus.FORBIDDEN, "UNAUTHORIZED_ACTION", cause);
    }
}
