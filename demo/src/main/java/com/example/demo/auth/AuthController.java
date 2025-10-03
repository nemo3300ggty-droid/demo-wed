package com.example.demo.auth;

import com.example.demo.user.User;
import com.example.demo.user.UserRepository;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

@Controller
@Validated
public class AuthController {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;

	public AuthController(UserRepository userRepository, PasswordEncoder passwordEncoder) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
	}

	@GetMapping("/login")
	public String loginPage() {
		return "login";
	}

	@GetMapping("/register")
	public String registerForm(Model model) {
		model.addAttribute("registerRequest", new RegisterRequest());
		return "register";
	}

	@PostMapping("/register")
	public String doRegister(@ModelAttribute("registerRequest") @Validated RegisterRequest req, Model model) {
		if (userRepository.findByUsername(req.getUsername()).isPresent()) {
			model.addAttribute("error", "Username already exists");
			return "register";
		}
		User user = new User();
		user.setUsername(req.getUsername());
		user.setPassword(passwordEncoder.encode(req.getPassword()));
		user.setRoles("ROLE_USER");
		userRepository.save(user);
		return "redirect:/login?registered";
	}

	public static class RegisterRequest {
		@NotBlank
		@Size(min = 3, max = 50)
		private String username;

		@NotBlank
		@Size(min = 6, max = 100)
		private String password;

		public String getUsername() { return username; }
		public void setUsername(String username) { this.username = username; }
		public String getPassword() { return password; }
		public void setPassword(String password) { this.password = password; }
	}
}


