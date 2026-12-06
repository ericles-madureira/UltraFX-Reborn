#include "ui/Theme.hpp"

#include <windows.h>

#include <filesystem>
#include <string>

namespace ufr::ui {

void ApplyTheme(float dpiScale) {
    ImGui::StyleColorsDark();
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowRounding = 6.0f;
    s.ChildRounding = 6.0f;
    s.FrameRounding = 4.0f;
    s.GrabRounding = 4.0f;
    s.PopupRounding = 6.0f;
    s.ScrollbarRounding = 6.0f;
    s.TabRounding = 4.0f;
    s.WindowPadding = ImVec2(12, 12);
    s.FramePadding = ImVec2(8, 5);
    s.ItemSpacing = ImVec2(8, 7);
    s.CellPadding = ImVec2(6, 4);
    s.WindowBorderSize = 0.0f;
    s.ChildBorderSize = 1.0f;

    ImVec4* c = s.Colors;
    c[ImGuiCol_WindowBg] = ImVec4(0.075f, 0.082f, 0.098f, 1.0f);
    c[ImGuiCol_ChildBg] = ImVec4(0.105f, 0.114f, 0.133f, 1.0f);
    c[ImGuiCol_PopupBg] = ImVec4(0.11f, 0.12f, 0.14f, 0.98f);
    c[ImGuiCol_Border] = ImVec4(0.20f, 0.22f, 0.26f, 1.0f);
    c[ImGuiCol_FrameBg] = ImVec4(0.15f, 0.16f, 0.19f, 1.0f);
    c[ImGuiCol_FrameBgHovered] = ImVec4(0.19f, 0.21f, 0.25f, 1.0f);
    c[ImGuiCol_FrameBgActive] = ImVec4(0.22f, 0.25f, 0.30f, 1.0f);
    c[ImGuiCol_TitleBg] = c[ImGuiCol_WindowBg];
    c[ImGuiCol_TitleBgActive] = c[ImGuiCol_WindowBg];
    c[ImGuiCol_Header] = ImVec4(0.18f, 0.22f, 0.30f, 1.0f);
    c[ImGuiCol_HeaderHovered] = ImVec4(0.22f, 0.28f, 0.38f, 1.0f);
    c[ImGuiCol_HeaderActive] = ImVec4(0.25f, 0.32f, 0.44f, 1.0f);
    c[ImGuiCol_Button] = ImVec4(0.19f, 0.22f, 0.28f, 1.0f);
    c[ImGuiCol_ButtonHovered] = ImVec4(0.25f, 0.30f, 0.38f, 1.0f);
    c[ImGuiCol_ButtonActive] = ImVec4(0.29f, 0.35f, 0.45f, 1.0f);
    c[ImGuiCol_CheckMark] = ImVec4(0.45f, 0.80f, 1.0f, 1.0f);
    c[ImGuiCol_TableHeaderBg] = ImVec4(0.14f, 0.15f, 0.18f, 1.0f);
    c[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt] = ImVec4(1, 1, 1, 0.025f);
    c[ImGuiCol_PlotHistogram] = ImVec4(0.36f, 0.70f, 1.0f, 1.0f);
    c[ImGuiCol_Separator] = c[ImGuiCol_Border];
    s.ScaleAllSizes(dpiScale);
}

Fonts LoadFonts(float dpiScale) {
    ImGuiIO& io = ImGui::GetIO();
    Fonts f;
    wchar_t windir[MAX_PATH] = {};
    GetWindowsDirectoryW(windir, MAX_PATH);
    const std::filesystem::path fonts = std::filesystem::path(windir) / L"Fonts";

    // Latin + Latin-1 (acentos do português: ç, ã, é, õ...) + pontuação geral (—, “ ”, …) + setas.
    static const ImWchar kRanges[] = {0x0020, 0x00FF, 0x2000, 0x206F, 0x2190, 0x21FF, 0};
    auto load = [&](const wchar_t* file, float size) -> ImFont* {
        std::error_code ec;
        const auto p = fonts / file;
        if (!std::filesystem::exists(p, ec)) return nullptr;
        return io.Fonts->AddFontFromFileTTF(p.string().c_str(), size * dpiScale, nullptr, kRanges);
    };
    f.regular = load(L"segoeui.ttf", 17.0f);
    if (!f.regular) {
        ImFontConfig cfg;
        cfg.SizePixels = 13.0f * dpiScale;
        f.regular = io.Fonts->AddFontDefault(&cfg);
    }
    f.title = load(L"segoeuib.ttf", 26.0f);
    if (!f.title) f.title = f.regular;
    f.mono = load(L"consola.ttf", 14.5f);
    if (!f.mono) f.mono = f.regular;
    io.FontDefault = f.regular;
    return f;
}

}  // namespace ufr::ui
