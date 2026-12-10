#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation

/// Generates FlowGate's original geometric prism `AppIcon.icns` into `macos/Resources/AppIcon.icns`.
func renderFlowGatePrism(pixelSize: Int) -> CGImage? {
    let size = max(16, pixelSize)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: size * 4,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        return nil
    }

    let s = CGFloat(size)
    ctx.interpolationQuality = .high
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let inset = s * 0.08
    let tileRect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let cornerRadius = tileRect.width * 0.225
    let tilePath = CGPath(
        roundedRect: tileRect,
        cornerWidth: cornerRadius,
        cornerHeight: cornerRadius,
        transform: nil
    )

    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    // Background deep indigo-obsidian gradient
    let bgColors: [CGColor] = [
        CGColor(red: 0.07, green: 0.11, blue: 0.22, alpha: 1.0),
        CGColor(red: 0.05, green: 0.08, blue: 0.16, alpha: 1.0),
        CGColor(red: 0.09, green: 0.14, blue: 0.27, alpha: 1.0),
    ]
    if let bgGrad = CGGradient(colorsSpace: colorSpace, colors: bgColors as CFArray, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(
            bgGrad,
            start: CGPoint(x: tileRect.minX, y: tileRect.maxY),
            end: CGPoint(x: tileRect.maxX, y: tileRect.minY),
            options: []
        )
    }

    // Optical radial glow behind the prism
    let glowCenter = CGPoint(x: s * 0.49, y: s * 0.50)
    let glowColors: [CGColor] = [
        CGColor(red: 0.18, green: 0.72, blue: 0.96, alpha: 0.30),
        CGColor(red: 0.35, green: 0.40, blue: 0.95, alpha: 0.12),
        CGColor(red: 0.05, green: 0.08, blue: 0.16, alpha: 0.0),
    ]
    if let glowGrad = CGGradient(colorsSpace: colorSpace, colors: glowColors as CFArray, locations: [0.0, 0.48, 1.0]) {
        ctx.drawRadialGradient(
            glowGrad,
            startCenter: glowCenter,
            startRadius: s * 0.02,
            endCenter: glowCenter,
            endRadius: s * 0.44,
            options: []
        )
    }

    // Subtle concentric optical telemetry rings
    ctx.setStrokeColor(CGColor(red: 0.55, green: 0.78, blue: 1.0, alpha: 0.07))
    ctx.setLineWidth(max(1.0, s * 0.004))
    for factor in [0.28, 0.38] as [CGFloat] {
        let r = s * factor
        ctx.strokeEllipse(in: CGRect(x: glowCenter.x - r, y: glowCenter.y - r, width: r * 2, height: r * 2))
    }

    func drawGlowingRay(
        from start: CGPoint,
        to end: CGPoint,
        coreWidth: CGFloat,
        glowWidth: CGFloat,
        coreColor: CGColor,
        glowColor: CGColor
    ) {
        ctx.saveGState()
        ctx.setLineCap(.round)
        ctx.setStrokeColor(glowColor)
        ctx.setLineWidth(glowWidth)
        ctx.move(to: start)
        ctx.addLine(to: end)
        ctx.strokePath()

        ctx.setStrokeColor(coreColor)
        ctx.setLineWidth(coreWidth)
        ctx.move(to: start)
        ctx.addLine(to: end)
        ctx.strokePath()
        ctx.restoreGState()
    }

    // Incoming beam
    let beamStart = CGPoint(x: tileRect.minX + tileRect.width * 0.06, y: s * 0.47)
    let beamHit = CGPoint(x: s * 0.39, y: s * 0.51)
    drawGlowingRay(
        from: beamStart,
        to: beamHit,
        coreWidth: s * 0.026,
        glowWidth: s * 0.075,
        coreColor: CGColor(red: 0.90, green: 0.98, blue: 1.0, alpha: 0.98),
        glowColor: CGColor(red: 0.32, green: 0.84, blue: 1.0, alpha: 0.45)
    )

    // Three refracted policy routing streams
    let exitOrigin = CGPoint(x: s * 0.56, y: s * 0.51)
    let streams: [(CGPoint, CGColor, CGColor)] = [
        (
            CGPoint(x: tileRect.maxX - tileRect.width * 0.06, y: s * 0.69),
            CGColor(red: 0.30, green: 0.95, blue: 0.68, alpha: 0.96),
            CGColor(red: 0.10, green: 0.85, blue: 0.55, alpha: 0.40)
        ),
        (
            CGPoint(x: tileRect.maxX - tileRect.width * 0.05, y: s * 0.50),
            CGColor(red: 0.34, green: 0.86, blue: 1.0, alpha: 0.98),
            CGColor(red: 0.14, green: 0.62, blue: 1.0, alpha: 0.42)
        ),
        (
            CGPoint(x: tileRect.maxX - tileRect.width * 0.07, y: s * 0.31),
            CGColor(red: 1.0, green: 0.68, blue: 0.34, alpha: 0.95),
            CGColor(red: 0.96, green: 0.45, blue: 0.38, alpha: 0.38)
        ),
    ]
    for (endPt, core, glow) in streams {
        drawGlowingRay(
            from: exitOrigin,
            to: endPt,
            coreWidth: s * 0.022,
            glowWidth: s * 0.062,
            coreColor: core,
            glowColor: glow
        )
        let nodeR = s * 0.024
        ctx.setFillColor(core)
        ctx.fillEllipse(in: CGRect(x: endPt.x - nodeR, y: endPt.y - nodeR, width: nodeR * 2, height: nodeR * 2))
    }

    // Geometric crystalline triangular prism
    let apex = CGPoint(x: s * 0.475, y: s * 0.77)
    let baseLeft = CGPoint(x: s * 0.275, y: s * 0.28)
    let baseRight = CGPoint(x: s * 0.675, y: s * 0.28)
    let innerCenter = CGPoint(x: s * 0.475, y: s * 0.46)

    let prismPath = CGMutablePath()
    prismPath.move(to: apex)
    prismPath.addLine(to: baseRight)
    prismPath.addLine(to: baseLeft)
    prismPath.closeSubpath()

    ctx.saveGState()
    ctx.addPath(prismPath)
    ctx.clip()
    let prismColors: [CGColor] = [
        CGColor(red: 0.82, green: 0.94, blue: 1.0, alpha: 0.36),
        CGColor(red: 0.28, green: 0.62, blue: 0.96, alpha: 0.24),
        CGColor(red: 0.14, green: 0.24, blue: 0.52, alpha: 0.42),
    ]
    if let prismGrad = CGGradient(colorsSpace: colorSpace, colors: prismColors as CFArray, locations: [0.0, 0.5, 1.0]) {
        ctx.drawLinearGradient(
            prismGrad,
            start: apex,
            end: CGPoint(x: s * 0.475, y: s * 0.26),
            options: []
        )
    }

    let dispersion = CGMutablePath()
    dispersion.move(to: beamHit)
    dispersion.addLine(to: CGPoint(x: s * 0.575, y: s * 0.555))
    dispersion.addLine(to: CGPoint(x: s * 0.595, y: s * 0.465))
    dispersion.closeSubpath()
    ctx.addPath(dispersion)
    ctx.setFillColor(CGColor(red: 0.78, green: 0.96, blue: 1.0, alpha: 0.38))
    ctx.fillPath()

    let leftFacet = CGMutablePath()
    leftFacet.move(to: apex)
    leftFacet.addLine(to: innerCenter)
    leftFacet.addLine(to: baseLeft)
    leftFacet.closeSubpath()
    ctx.addPath(leftFacet)
    ctx.setFillColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.11))
    ctx.fillPath()

    let bottomFacet = CGMutablePath()
    bottomFacet.move(to: baseLeft)
    bottomFacet.addLine(to: innerCenter)
    bottomFacet.addLine(to: baseRight)
    bottomFacet.closeSubpath()
    ctx.addPath(bottomFacet)
    ctx.setFillColor(CGColor(red: 0.05, green: 0.12, blue: 0.28, alpha: 0.26))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.addPath(prismPath)
    ctx.setStrokeColor(CGColor(red: 0.86, green: 0.96, blue: 1.0, alpha: 0.92))
    ctx.setLineWidth(max(1.5, s * 0.014))
    ctx.setLineJoin(.round)
    ctx.strokePath()

    ctx.setStrokeColor(CGColor(red: 0.85, green: 0.95, blue: 1.0, alpha: 0.35))
    ctx.setLineWidth(max(1.0, s * 0.006))
    ctx.move(to: apex)
    ctx.addLine(to: innerCenter)
    ctx.move(to: baseLeft)
    ctx.addLine(to: innerCenter)
    ctx.move(to: baseRight)
    ctx.addLine(to: innerCenter)
    ctx.strokePath()

    ctx.restoreGState()
    ctx.addPath(tilePath)
    ctx.setStrokeColor(CGColor(red: 0.72, green: 0.88, blue: 1.0, alpha: 0.34))
    ctx.setLineWidth(max(1.0, s * 0.012))
    ctx.strokePath()

    return ctx.makeImage()
}

let args = CommandLine.arguments
let scriptURL = URL(fileURLWithPath: args[0]).standardizedFileURL
let repoRoot = scriptURL.deletingLastPathComponent().deletingLastPathComponent()
let outputPath = args.count > 1
    ? URL(fileURLWithPath: args[1]).standardizedFileURL
    : repoRoot.appendingPathComponent("macos/Resources/AppIcon.icns")

let fm = FileManager.default
try fm.createDirectory(at: outputPath.deletingLastPathComponent(), withIntermediateDirectories: true)

let tmpDir = fm.temporaryDirectory.appendingPathComponent("flowgate-iconset-\(UUID().uuidString)")
let iconsetDir = tmpDir.appendingPathComponent("AppIcon.iconset")
try fm.createDirectory(at: iconsetDir, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmpDir) }

let specs: [(name: String, pixels: Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for spec in specs {
    guard let cg = renderFlowGatePrism(pixelSize: spec.pixels) else {
        fputs("error: failed to render \(spec.name)\n", stderr)
        exit(1)
    }
    let rep = NSBitmapImageRep(cgImage: cg)
    rep.size = NSSize(width: spec.pixels, height: spec.pixels)
    guard let data = rep.representation(using: .png, properties: [:]) else {
        fputs("error: failed to encode PNG for \(spec.name)\n", stderr)
        exit(1)
    }
    try data.write(to: iconsetDir.appendingPathComponent(spec.name))
}

let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconsetDir.path, "-o", outputPath.path]
try iconutil.run()
iconutil.waitUntilExit()

guard iconutil.terminationStatus == 0 else {
    fputs("error: iconutil exited with status \(iconutil.terminationStatus)\n", stderr)
    exit(1)
}

print("Generated \(outputPath.path)")
