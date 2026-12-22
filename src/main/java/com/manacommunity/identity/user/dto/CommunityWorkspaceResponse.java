package com.manacommunity.identity.user.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class CommunityWorkspaceResponse {
    private Long id;
    private String name;
    private String type;
    private String role;
    private boolean current;
}
