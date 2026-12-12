#!/usr/bin/env node
/**
 * capture-burp.mjs — screenshot the Burp Suite window for request/response evidence.
 *
 * Finds the running Burp Suite window, brings it to the foreground, and captures it.
 * Use after sending a proving request through Burp (BURP_PROXY=127.0.0.1:8080 in send-as.mjs)
 * so the request is visible in Burp's HTTP History or Repeater tab.
 *
 * The operator (or cursor agent) should navigate Burp to show:
 *   - The Request tab → run with --request
 *   - The Response tab → run with --response
 *   - Both (full window) → run with no flag (default)
 *
 * Usage:
 *   node report/capture-burp.mjs out/<host> <fid> [--request|--response]
 *   node report/capture-burp.mjs out/<host> <fid> --request --response   (both, saved separately)
 *
 * Output: evidence/<fid>-burp-req.png and/or evidence/<fid>-burp-res.png
 * Env:    BURP_WINDOW_TITLE (default: "Burp Suite"), CAPTURE_DELAY_MS (default: 500)
 */
import { execSync } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const [,, outArg, fid, ...flags] = process.argv;
if (!outArg || !fid) { console.error('usage: node report/capture-burp.mjs out/<host> <fid> [--request] [--response]'); process.exit(1); }

const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(outArg);
if (!existsSync(DIR)) DIR = path.resolve(OUTROOT, outArg);
const EVDIR = path.join(DIR, 'evidence');
mkdirSync(EVDIR, { recursive: true });

const wantReq = flags.includes('--request');
const wantRes = flags.includes('--response');
const wantBoth = (!wantReq && !wantRes) || (wantReq && wantRes);

const BURP_TITLE = process.env.BURP_WINDOW_TITLE || 'Burp Suite';
const DELAY = Number(process.env.CAPTURE_DELAY_MS || 500);

function captureWindow(outputPath, label) {
  const ps = `
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Drawing;
using System.Drawing.Imaging;
public class WinCapture {
    [DllImport("user32.dll")] public static extern IntPtr FindWindow(string lpClassName, string lpWindowName);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    public static IntPtr targetHwnd = IntPtr.Zero;
    public static bool EnumCallback(IntPtr hWnd, IntPtr lParam) {
        if (!IsWindowVisible(hWnd)) return true;
        var sb = new System.Text.StringBuilder(256);
        GetWindowText(hWnd, sb, 256);
        if (sb.ToString().Contains("${BURP_TITLE.replace(/"/g, '\\"')}")) { targetHwnd = hWnd; return false; }
        return true;
    }
    public static string Capture(string outPath) {
        EnumWindows(new EnumWindowsProc(EnumCallback), IntPtr.Zero);
        if (targetHwnd == IntPtr.Zero) return "ERROR:window_not_found";
        SetForegroundWindow(targetHwnd);
        System.Threading.Thread.Sleep(${DELAY});
        RECT rect; GetWindowRect(targetHwnd, out rect);
        int w = rect.Right - rect.Left; int h = rect.Bottom - rect.Top;
        if (w <= 0 || h <= 0) return "ERROR:invalid_rect";
        using (var bmp = new Bitmap(w, h)) {
            using (var g = Graphics.FromImage(bmp)) { g.CopyFromScreen(rect.Left, rect.Top, 0, 0, new Size(w, h)); }
            bmp.Save(outPath, ImageFormat.Png);
        }
        return "OK:" + w + "x" + h;
    }
}
'@ -ReferencedAssemblies System.Drawing
[WinCapture]::Capture("${outputPath.replace(/\\/g, '\\\\')}")
`;
  try {
    const result = execSync(`powershell -NoProfile -Command "${ps.replace(/"/g, '\\"').replace(/\r?\n/g, '; ')}"`,
      { encoding: 'utf8', timeout: 15000, stdio: ['pipe', 'pipe', 'pipe'] }).trim();
    if (result.startsWith('OK:')) {
      console.log(`  ✓ ${label}: ${path.basename(outputPath)} (${result.slice(3)})`);
      return true;
    }
    if (result.includes('window_not_found')) {
      console.error(`  ✗ ${label}: Burp Suite window not found (is it running? title must contain "${BURP_TITLE}")`);
    } else {
      console.error(`  ✗ ${label}: ${result}`);
    }
    return false;
  } catch (e) {
    console.error(`  ✗ ${label}: ${String(e.message).slice(0, 150)}`);
    return false;
  }
}

let ok = 0;
if (wantBoth || wantReq) {
  console.log('[capture-burp] Navigate Burp to show the REQUEST, then press Enter (or set CAPTURE_DELAY_MS for auto)…');
  if (!process.env.CAPTURE_DELAY_MS && !process.env.CI) {
    try { require('readline').createInterface({ input: process.stdin }).question(''); } catch {}
  }
  if (captureWindow(path.join(EVDIR, `${fid}-burp-req.png`), 'Request')) ok++;
}
if (wantBoth || wantRes) {
  console.log('[capture-burp] Navigate Burp to show the RESPONSE, then press Enter…');
  if (!process.env.CAPTURE_DELAY_MS && !process.env.CI) {
    try { require('readline').createInterface({ input: process.stdin }).question(''); } catch {}
  }
  if (captureWindow(path.join(EVDIR, `${fid}-burp-res.png`), 'Response')) ok++;
}

console.log(`[capture-burp] ${ok} screenshot(s) saved`);
if (!ok) process.exit(5);
