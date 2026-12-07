/* =================================
   AUTHENTICATION JAVASCRIPT
   Show / Hide Password
================================= */

document.addEventListener("DOMContentLoaded", function () {
  const passwordToggles = document.querySelectorAll(".auth-password-toggle");

  passwordToggles.forEach(function (button) {
    button.addEventListener("click", function () {
      const targetId = button.dataset.target;

      const passwordInput = document.getElementById(targetId);

      if (!passwordInput) {
        return;
      }

      const isPassword = passwordInput.type === "password";

      passwordInput.type = isPassword ? "text" : "password";

      button.textContent = isPassword ? "Hide" : "Show";

      button.setAttribute("aria-pressed", isPassword ? "true" : "false");

      button.setAttribute(
        "aria-label",
        isPassword ? "Hide password" : "Show password",
      );
    });
  });
});
