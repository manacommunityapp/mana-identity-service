package com.manacommunity.identity.user.dto;

import jakarta.validation.constraints.NotNull;
import lombok.Data;

@Data
public class SwitchCommunityRequest {
    @NotNull(message = "communityId is required")
    private Long communityId;
}
