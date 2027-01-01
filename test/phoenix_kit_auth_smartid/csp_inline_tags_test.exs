defmodule PhoenixKitAuthSmartID.CSPInlineTagsTest do
  @moduledoc """
  The module's pages work under a host Content-Security-Policy that allows
  inline code by nonce only (`script-src 'self' 'nonce-…'`; core's
  `guides/content-security-policy.md`). Today they render no inline
  `<script>`/`<style>`, no `style` attribute, no inline event handler and ship no JavaScript, so
  nothing needs a nonce; this test keeps it that way. A page that needs one
  takes the nonce through a feature-detecting helper, as
  `phoenix_kit_hello_world`'s `Web.CSP` and its `csp_inline_tags_test.exs` do.
  """
  use ExUnit.Case, async: true

  @events ~w(click dblclick change input submit reset invalid select focus blur focusin focusout
             keydown keyup keypress load error scroll wheel resize toggle contextmenu copy cut
             paste drop) ++
            ~w(mousedown mouseup mouseover mouseout mousemove mouseenter mouseleave) ++
            ~w(touchstart touchend touchmove pointerdown pointerup pointermove) ++
            ~w(dragstart dragend dragover dragenter dragleave animationend transitionend)
  @handler Regex.compile!(
             "\\son(?!ly=)[a-z]+=[\"'{]|\\son(?:#{Enum.join(@events, "|")})\\s*=\\s*[\"'{]"
           )
  @js_url ~r/\b(?:href|src|action|formaction)\s*=\s*["'{]\s*["']?\s*javascript:/i
  # A `style="…"` attribute needs `style-src 'unsafe-inline'`; no nonce covers it.
  @style_attribute ~r/\sstyle\s*=\s*["'{]/
  @inline_tag ~r/<(script|style)\b(?![^>]*\bsrc=)[^>]*>/

  test "no inline <script> or <style> in lib/" do
    offenders = offending_lines(&(&1 =~ @inline_tag))

    assert offenders == [],
           "inline tags need the page's nonce under a nonce-only policy (see the moduledoc):\n" <>
             Enum.join(offenders, "\n")
  end

  test "no markup in lib/ carries an inline event handler, a style attribute or a javascript: URL" do
    offenders =
      offending_lines(&(&1 =~ @handler or &1 =~ @js_url or &1 =~ @style_attribute))

    assert offenders == [],
           "no nonce covers an attribute; use a `phx-` binding, a hook or a class instead:\n" <>
             Enum.join(offenders, "\n")
  end

  test "the patterns match what they are meant to" do
    assert ~s[<ul onclick="x()">] =~ @handler
    assert ~s(<img onerror = 'x'>) =~ @handler
    assert ~s[<a href="javascript:void(0)">] =~ @js_url
    assert ~s(<style>) =~ @inline_tag
    assert ~s(<div style="color: red">) =~ @style_attribute
    assert ~s(<div class="x" style={@style}>) =~ @style_attribute
    refute ~s(<div data-style="x">) =~ @style_attribute
    refute ~s(<script src="/x.js">) =~ @inline_tag
    refute ~s(<button phx-click="go">) =~ @handler
    refute ~s(only = "x") =~ @handler
  end

  test "the module ships no JavaScript" do
    assert Path.wildcard("{lib,priv}/**/*.{js,ts}") == []
  end

  # Lines of lib/ outside comments, as "path:line".
  defp offending_lines(match?) do
    for path <- Path.wildcard("lib/**/*.{ex,heex}"),
        {line, number} <- path |> File.read!() |> String.split("\n") |> Enum.with_index(1),
        not (line =~ ~r/^\s*(#|iex>|\.\.\.>)/),
        match?.(line),
        do: "#{path}:#{number}"
  end
end
