document.addEventListener('DOMContentLoaded', () => {
    const flashAlerts = document.querySelectorAll('.flash-messages .alert');
    if (flashAlerts.length > 0) {
        flashAlerts.forEach((alertEl) => {
            setTimeout(() => {
                alertEl.style.transition = 'opacity 0.35s ease, transform 0.35s ease, max-height 0.35s ease, margin 0.35s ease, padding 0.35s ease';
                alertEl.style.opacity = '0';
                alertEl.style.transform = 'translateY(-6px)';
                alertEl.style.maxHeight = '0';
                alertEl.style.margin = '0';
                alertEl.style.paddingTop = '0';
                alertEl.style.paddingBottom = '0';
                alertEl.style.overflow = 'hidden';
                setTimeout(() => {
                    alertEl.remove();
                    const flashContainer = document.querySelector('.flash-messages');
                    if (flashContainer && flashContainer.children.length === 0) {
                        flashContainer.remove();
                    }
                }, 380);
            }, 3000);
        });
    }
    
    // --- REGISTRATION PAGE LOGIC ---
    const emailInput = document.getElementById('email');
    const emailHintText = document.getElementById('emailHintText');
    const emailValidIcon = document.getElementById('emailValidIcon');

    // Email Regex Execution safely scoped mitigating null reference crashes on other pages
    if (emailInput) {
        emailInput.addEventListener('input', () => {
            const emailValue = emailInput.value;
            if (emailValue.length === 0) {
                if(emailHintText) emailHintText.style.display = 'none';
                if(emailValidIcon) emailValidIcon.textContent = '';
                return;
            }
            
            const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
            
            if (emailRegex.test(emailValue)) {
                if(emailHintText) {
                    emailHintText.style.display = 'block';
                    emailHintText.style.color = 'var(--success)';
                    emailHintText.textContent = 'Valid email syntax format.';
                }
                if(emailValidIcon) {
                    emailValidIcon.textContent = '✓';
                    emailValidIcon.style.color = 'var(--success)';
                }
            } else {
                if(emailHintText) {
                    emailHintText.style.display = 'block';
                    emailHintText.style.color = 'var(--error)';
                    emailHintText.textContent = 'Invalid email syntax detected.';
                }
                if(emailValidIcon) {
                    emailValidIcon.textContent = '✗';
                    emailValidIcon.style.color = 'var(--error)';
                }
            }
        });
    }

    const passwordInput = document.getElementById('password');
    const confirmPasswordInput = document.getElementById('confirm_password');
    const strengthBar = document.getElementById('strengthBar');
    const strengthText = document.getElementById('strengthText');
    const matchText = document.getElementById('matchText');
    const submitBtn = document.getElementById('submitBtn');

    // Policy Rule UI Elements
    const ruleLength = document.getElementById('rule-length');
    const ruleUpper = document.getElementById('rule-upper');
    const ruleLower = document.getElementById('rule-lower');
    const ruleNumber = document.getElementById('rule-number');
    const ruleSpecial = document.getElementById('rule-special');
    
    function validateForm() {
        if (!passwordInput || !confirmPasswordInput || !submitBtn) return;
        const p1 = passwordInput.value;
        const p2 = confirmPasswordInput.value;
        let strengthValid = (p1.length >= 12 && /[A-Z]/.test(p1) && /[a-z]/.test(p1) && /[0-9]/.test(p1) && /[^A-Za-z0-9]/.test(p1));
        let matchValid = (p1 === p2 && p1 !== '');
        
        submitBtn.disabled = !(strengthValid && matchValid);
    }

    function updateStrength() {
        if (!passwordInput) return;
        const p = passwordInput.value;
        let score = 0;

        if (p.length >= 12) { score++; ruleLength?.classList.add('valid'); } else { ruleLength?.classList.remove('valid'); }
        if (/[A-Z]/.test(p)) { score++; ruleUpper?.classList.add('valid'); } else { ruleUpper?.classList.remove('valid'); }
        if (/[a-z]/.test(p)) { score++; ruleLower?.classList.add('valid'); } else { ruleLower?.classList.remove('valid'); }
        if (/[0-9]/.test(p)) { score++; ruleNumber?.classList.add('valid'); } else { ruleNumber?.classList.remove('valid'); }
        if (/[^A-Za-z0-9]/.test(p)) { score++; ruleSpecial?.classList.add('valid'); } else { ruleSpecial?.classList.remove('valid'); }

        if (strengthBar && strengthText) {
            switch(score) {
                case 0:
                case 1:
                case 2:
                    strengthBar.style.width = '20%';
                    strengthBar.style.background = 'var(--weak)';
                    strengthText.textContent = 'Weak Password - Follow policies';
                    break;
                case 3:
                case 4:
                    strengthBar.style.width = '60%';
                    strengthBar.style.background = 'var(--fair)';
                    strengthText.textContent = 'Fair Password - Almost there';
                    break;
                case 5:
                    strengthBar.style.width = '100%';
                    strengthBar.style.background = 'var(--strong)';
                    strengthText.textContent = 'Strong Password Pattern Verified';
                    break;
            }
        }
        validateForm();
    }

    if (passwordInput) passwordInput.addEventListener('input', updateStrength);

    if (confirmPasswordInput) {
        confirmPasswordInput.addEventListener('input', () => {
            if (!passwordInput) return;
            const p1 = passwordInput.value;
            const p2 = confirmPasswordInput.value;
            if (matchText) {
                if (p2.length === 0) {
                    matchText.textContent = '';
                } else if (p1 === p2) {
                    matchText.textContent = 'Passwords logically match ✓';
                    matchText.style.color = 'var(--success)';
                } else {
                    matchText.textContent = 'Passwords do not match ✗';
                    matchText.style.color = 'var(--error)';
                }
            }
            validateForm();
        });
    }

    const refreshCaptcha = document.getElementById('refreshCaptcha');
    const captchaImage = document.getElementById('captchaImage');

    if (refreshCaptcha && captchaImage) {
        refreshCaptcha.addEventListener('click', () => {
            const currentSrc = new URL(captchaImage.src, window.location.origin);
            const type = currentSrc.searchParams.get('type') || 'register';
            captchaImage.src = `/captcha_image?type=${type}&t=${new Date().getTime()}`;
        });
    }



    // --- TECHTROOPS DASHBOARD INTERACTIVITY ---

    // Navigational Tab Switching (SPA-style)
    window.switchView = function(viewId, navElement) {
        // Hide all sections
        const sections = document.querySelectorAll('.dashboard-view-section');
        sections.forEach(s => s.style.display = 'none');

        // Show target section
        const target = document.getElementById(viewId);
        if (target) {
            target.style.display = 'block';
            // Trigger animation
            target.style.animation = 'none';
            target.offsetHeight; // trigger reflow
            target.style.animation = 'fadeIn 0.3s ease-out';
        }

        // Update active state in sidebar
        if (navElement) {
            const navItems = document.querySelectorAll('.nav-item');
            navItems.forEach(item => item.classList.remove('active'));
            navElement.classList.add('active');
        }
    };

    const dashboardNavItems = document.querySelectorAll('.nav-item[data-view]');
    if (dashboardNavItems.length > 0) {
        dashboardNavItems.forEach((item) => {
            item.addEventListener('click', () => {
                const targetView = item.getAttribute('data-view');
                if (targetView) {
                    window.switchView(targetView, item);
                }
            });
        });

        const requestedView = new URLSearchParams(window.location.search).get('view');
        if (requestedView === 'settings') {
            const settingsNav = document.querySelector('.nav-item[data-view="view-settings"]');
            if (settingsNav) {
                window.switchView('view-settings', settingsNav);
            }
        }
    }

    const loginBlockMessage = document.getElementById('loginBlockMessage');
    const loginBlockSeconds = document.getElementById('loginBlockSeconds');
    if (loginBlockMessage && loginBlockSeconds) {
        let remaining = parseInt(loginBlockMessage.getAttribute('data-remaining') || '0', 10);
        if (!Number.isNaN(remaining) && remaining > 0) {
            const timer = setInterval(() => {
                remaining -= 1;
                if (remaining <= 0) {
                    clearInterval(timer);
                    loginBlockSeconds.textContent = '0';
                    window.location.reload();
                    return;
                }
                loginBlockSeconds.textContent = String(remaining);
            }, 1000);
        }
    }

});
