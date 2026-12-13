# VEZA UI & Design System

> "A quieter place to talk."

This directory contains the visual architecture, design system specifications, reference moodboards, and application screenshot gallery for **VEZA 1.0.0**.

---

## 1. Directory Structure

The visual documentation directory is strictly uppercase `UI/`:

```text
UI/
├── README.md                     # Comprehensive UI architecture & design guide
├── inventory.md                  # Desktop & mobile screen and modal gallery
├── references/                   # Approved reference moodboards & style guides
│   ├── Premium Brown VEZA Chat Interface.png
│   ├── VEZA Account Settings Interface.png
│   ├── VEZA Chat List with Glowing Waves.png
│   ├── VEZA Dark Chat Interface.png
│   ├── VEZA Dark Mode Settings Screen.png
│   ├── VEZA Profile in Dark Chocolate UI.png
│   ├── VEZA Trust Center Dashboard.png
│   └── VEZA Trust Center Interface.png
└── screenshots/                  # Authentic rendered application screenshots
    ├── desktop/                  # Desktop layout viewports (1440 × 900)
    │   ├── 01_auth_login.png ... 27_manage_folders_modal.png
    │   ├── chat.png, conversation.png, profile.png, settings.png, trust-center.png
    ├── mobile/                   # Responsive mobile viewports (390 × 844)
    │   ├── 01_auth_login.png ... 27_manage_folders_modal.png
    │   ├── chats.png, conversation.png, discover.png, group-chat.png, profile.png
    ├── overlays/                 # Isolated modal dialogs & action sheets
    │   ├── desktop_create_group_modal.png ... desktop_safety_number_modal.png
    │   └── mobile_create_group_modal.png ... mobile_safety_number_modal.png
    ├── groups/                   # Group messaging & administration showcases
    │   ├── create-group-modal.png, group-chat.png, group-settings.png
    └── discover/                 # Community exploration & contact discovery
        ├── discover-communities.png, discover-people.png
```

---

## 2. Design System & Visual Identity

VEZA adheres to a tranquil, luxury-grade aesthetic designed to eliminate notification fatigue and visual clutter.

### Color Palette
- **Deep Background:** `#100E0C` (Dark Chocolate / Obsidian)
- **Glass Surfaces:** `rgba(26, 19, 26, 0.72)` with `backdrop-filter: blur(24px)`
- **Borders & Dividers:** `rgba(222, 201, 178, 0.12)`
- **Champagne Gold (Primary Accent):** `#DEC9B2` / `#C8B89A`
- **Text Ivory (High Contrast):** `#F2EFE8`
- **Text Muted (Secondary):** `#A8A29E` / `#827E76`
- **Verified Accent:** `#34C759` (Subtle Emerald) / `#C8B89A` (Champagne Gold)

### Typography
- **Headings & Display:** *Crimson Pro* (Serif, warm editorial elegance)
- **Interface & Chat Envelopes:** *Inter* (Sans-serif, clean, ultra-legible at small sizes)
- **Monospace & Cryptographic Hashes:** *JetBrains Mono* / *ui-monospace*

### Animation & Micro-Interactions
- Smooth spring curves: `cubic-bezier(0.16, 1, 0.3, 1)`
- Subtle hover transitions (150ms–240ms) with `prefers-reduced-motion` compliance.
- Hardware-accelerated SVG atmospheric ribbon waves.

---

## 3. Visual Previews

### Desktop Experience (1440 × 900)

| One-on-One E2EE Chat | VEZA Group Messaging |
|:---:|:---:|
| ![VEZA Desktop Chat](screenshots/desktop/05_chat_conversation.png) | ![VEZA Group Chat](screenshots/desktop/08_group_conversation.png) |

| Discover & Recommendations | Trust Center & Cryptography |
|:---:|:---:|
| ![VEZA Discover People](screenshots/desktop/11_discover_people.png) | ![VEZA Trust Center](screenshots/desktop/17_trust_center_dashboard.png) |

### Mobile Experience (390 × 844)

| Mobile Chat Thread | Mobile Group View | Mobile Discovery Feed |
|:---:|:---:|:---:|
| ![Mobile Conversation](screenshots/mobile/05_chat_conversation.png) | ![Mobile Group Chat](screenshots/mobile/08_group_conversation.png) | ![Mobile Discover](screenshots/mobile/11_discover_people.png) |

---

## 4. Master Screen Inventory

For the full detailed table of all 27 application pages across both desktop and mobile viewports, including modal overlay states, see [inventory.md](inventory.md).

---

## 5. Viewing Screenshots in Local Preview Mode

UI screens can be previewed locally using the frontend build (`cd frontend && npm run build && npm run preview`) or with offline mock preview enabled in `frontend/.env` (`VITE_USE_MOCK_SERVICES=true`).
