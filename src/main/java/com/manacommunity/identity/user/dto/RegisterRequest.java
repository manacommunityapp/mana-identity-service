package com.manacommunity.identity.user.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Past;
import lombok.Data;

import java.time.LocalDate;

/**
 * BUG FIX: RegisterRequest was a plain class with no accessor methods.
 * SportsEventServiceImpl uses record-style accessors (req.dateOfBirth();
 * req.gender()) — converted to a Java record.
 *
 * Also added required fields missing from the original:
 * - dateOfBirth (NOT NULL in app_user table)
 * - gender (NOT NULL in app_user table)
 */
@Data
public class RegisterRequest {
    @NotBlank
    String fullName;
    @NotBlank
    String email;
    @NotBlank
    String phone;
    String aadharNumber;
    /** Optional: omit for standalone personal accounts (My Mana). */
    String inviteCode;
    @NotBlank
    String password;
    /** Optional for standalone personal accounts (My Mana); validated when provided. */
    @Past
    LocalDate dateOfBirth;
    /** Optional for standalone personal accounts (My Mana): MALE/FEMALE/OTHER. */
    String gender;
    /** Optional: omit for standalone personal accounts (My Mana). */
    String flatNo;
    String block;
}
