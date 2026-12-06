#pragma once
// Tema escuro e fontes da interface.

#include <imgui.h>

namespace ufr::ui {

struct Fonts {
    ImFont* regular = nullptr;
    ImFont* title = nullptr;
    ImFont* mono = nullptr;
};

namespace colors {
inline constexpr ImVec4 kGreen{0.36f, 0.84f, 0.45f, 1.0f};
inline constexpr ImVec4 kRed{0.95f, 0.36f, 0.36f, 1.0f};
inline constexpr ImVec4 kAmber{0.98f, 0.72f, 0.25f, 1.0f};
inline constexpr ImVec4 kBlue{0.45f, 0.70f, 1.0f, 1.0f};
inline constexpr ImVec4 kMuted{0.60f, 0.63f, 0.68f, 1.0f};
inline constexpr ImVec4 kText{0.90f, 0.92f, 0.95f, 1.0f};
}  // namespace colors

void ApplyTheme(float dpiScale);
Fonts LoadFonts(float dpiScale);

}  // namespace ufr::ui
