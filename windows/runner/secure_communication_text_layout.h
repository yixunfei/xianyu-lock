#pragma once
#include <windows.h>
#include <algorithm>

// The caller owns locked UTF-16 storage. Layout borrows spans without creating
// plaintext strings, and wraps even an uninterrupted invitation exchange key.
inline int LayoutCommunicationText(HDC dc, const wchar_t* text, size_t length,
    RECT bounds, bool draw) {
  TEXTMETRICW metrics{};
  if (!::GetTextMetricsW(dc, &metrics)) return 0;
  const int line_height = metrics.tmHeight + metrics.tmExternalLeading + 3;
  const int width = std::max(1, static_cast<int>(bounds.right - bounds.left));
  int top = bounds.top;
  size_t cursor = 0;
  while (cursor < length) {
    size_t end = cursor;
    while (end < length && text[end] != L'\r' && text[end] != L'\n') ++end;
    if (end == cursor) {
      if (text[cursor++] == L'\r' && cursor < length && text[cursor] == L'\n') ++cursor;
      top += line_height;
      continue;
    }
    int fitted = 0;
    SIZE extent{};
    if (!::GetTextExtentExPointW(dc, text + cursor, static_cast<int>(end - cursor),
        width, &fitted, nullptr, &extent)) return 0;
    size_t count = static_cast<size_t>(std::max(1, fitted));
    if (cursor + count < end && text[cursor + count] >= 0xdc00 && text[cursor + count] <= 0xdfff) {
      count = count == 1 ? 2 : count - 1;
    }
    if (count < end - cursor) {
      for (size_t split = count; split > 0; --split) {
        if (text[cursor + split - 1] == L' ') { count = split; break; }
      }
    }
    if (draw) {
      ::TextOutW(dc, bounds.left, top, text + cursor, static_cast<int>(count));
    }
    top += line_height;
    cursor += count;
    if (cursor == end && cursor < length) {
      if (text[cursor++] == L'\r' && cursor < length && text[cursor] == L'\n') ++cursor;
    }
  }
  return top - bounds.top;
}
