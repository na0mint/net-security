package ru.lab.netsecurity;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;

@Controller
class PageController {
    @ModelAttribute("currentUser")
    String currentUser(@AuthenticationPrincipal OidcUser user) {
        return user == null ? null : user.getPreferredUsername();
    }

    @GetMapping("/")
    String home() {
        return "home";
    }

    @GetMapping("/network")
    String network() {
        return "network";
    }

    @GetMapping("/profile")
    String profile(@AuthenticationPrincipal OidcUser user, Model model) {
        model.addAttribute("username", user.getPreferredUsername());
        model.addAttribute("issuer", user.getIssuer());
        return "profile";
    }

    @GetMapping("/forbidden")
    String forbidden() {
        return "forbidden";
    }
}
