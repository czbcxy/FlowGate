import AppKit
import CoreGraphics
import Foundation

/// Clean-room original procedural icon renderer for FlowGate:
/// a dark sapphire-slate glass tile housing a luminous triangular splitting prism
/// refracting an incoming traffic beam into three color-coded policy streams.
public enum AppIconRenderer {
    public static func renderCGImage(pixelSize: Int) -> CGImage? {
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

        // 1. Rounded macOS squircle-like icon tile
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

        // Deep midnight indigo-to-obsidian diagonal gradient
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

        // Subtle atmospheric radial glow behind the prism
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

        // Subtle precision grid rings (optical telemetry motif)
        ctx.setStrokeColor(CGColor(red: 0.55, green: 0.78, blue: 1.0, alpha: 0.07))
        ctx.setLineWidth(max(1.0, s * 0.004))
        for factor in [0.28, 0.38] as [CGFloat] {
            let r = s * factor
            ctx.strokeEllipse(in: CGRect(x: glowCenter.x - r, y: glowCenter.y - r, width: r * 2, height: r * 2))
        }

        // 2. Incoming unified light beam (left -> prism left face)
        let beamStart = CGPoint(x: tileRect.minX + tileRect.width * 0.06, y: s * 0.47)
        let beamHit = CGPoint(x: s * 0.39, y: s * 0.51)

        drawGlowingRay(
            in: ctx,
            from: beamStart,
            to: beamHit,
            coreWidth: s * 0.026,
            glowWidth: s * 0.075,
            coreColor: CGColor(red: 0.90, green: 0.98, blue: 1.0, alpha: 0.98),
            glowColor: CGColor(red: 0.32, green: 0.84, blue: 1.0, alpha: 0.45)
        )

        // 3. Refracted 3-way policy streams exiting right face of the prism
        let exitOrigin = CGPoint(x: s * 0.56, y: s * 0.51)
        let streams: [(CGPoint, CGColor, CGColor)] = [
            // Stream 1: Emerald (Direct / Local)
            (
                CGPoint(x: tileRect.maxX - tileRect.width * 0.06, y: s * 0.69),
                CGColor(red: 0.30, green: 0.95, blue: 0.68, alpha: 0.96),
                CGColor(red: 0.10, green: 0.85, blue: 0.55, alpha: 0.40)
            ),
            // Stream 2: Cyan-Azure (Primary Tunnel)
            (
                CGPoint(x: tileRect.maxX - tileRect.width * 0.05, y: s * 0.50),
                CGColor(red: 0.34, green: 0.86, blue: 1.0, alpha: 0.98),
                CGColor(red: 0.14, green: 0.62, blue: 1.0, alpha: 0.42)
            ),
            // Stream 3: Coral-Amber (Multi-hop / Policy Gate)
            (
                CGPoint(x: tileRect.maxX - tileRect.width * 0.07, y: s * 0.31),
                CGColor(red: 1.0, green: 0.68, blue: 0.34, alpha: 0.95),
                CGColor(red: 0.96, green: 0.45, blue: 0.38, alpha: 0.38)
            ),
        ]

        for (endPt, core, glow) in streams {
            drawGlowingRay(
                in: ctx,
                from: exitOrigin,
                to: endPt,
                coreWidth: s * 0.022,
                glowWidth: s * 0.062,
                coreColor: core,
                glowColor: glow
            )
            // Small luminous endpoint node
            let nodeR = s * 0.024
            ctx.setFillColor(core)
            ctx.fillEllipse(in: CGRect(x: endPt.x - nodeR, y: endPt.y - nodeR, width: nodeR * 2, height: nodeR * 2))
        }

        // 4. Central geometric crystalline triangular prism
        let apex = CGPoint(x: s * 0.475, y: s * 0.77)
        let baseLeft = CGPoint(x: s * 0.275, y: s * 0.28)
        let baseRight = CGPoint(x: s * 0.675, y: s * 0.28)
        let innerCenter = CGPoint(x: s * 0.475, y: s * 0.46)

        let prismPath = CGMutablePath()
        prismPath.move(to: apex)
        prismPath.addLine(to: baseRight)
        prismPath.addLine(to: baseLeft)
        prismPath.closeSubpath()

        // Translucent frosted glass fill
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

        // Internal dispersion band inside the prism
        let dispersion = CGMutablePath()
        dispersion.move(to: beamHit)
        dispersion.addLine(to: CGPoint(x: s * 0.575, y: s * 0.555))
        dispersion.addLine(to: CGPoint(x: s * 0.595, y: s * 0.465))
        dispersion.closeSubpath()
        ctx.addPath(dispersion)
        ctx.setFillColor(CGColor(red: 0.78, green: 0.96, blue: 1.0, alpha: 0.38))
        ctx.fillPath()

        // Facet shading lines for 3D glass depth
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

        // Crisp luminous prism outline
        ctx.addPath(prismPath)
        ctx.setStrokeColor(CGColor(red: 0.86, green: 0.96, blue: 1.0, alpha: 0.92))
        ctx.setLineWidth(max(1.5, s * 0.014))
        ctx.setLineJoin(.round)
        ctx.strokePath()

        // Internal ridge lines
        ctx.setStrokeColor(CGColor(red: 0.85, green: 0.95, blue: 1.0, alpha: 0.35))
        ctx.setLineWidth(max(1.0, s * 0.006))
        ctx.move(to: apex)
        ctx.addLine(to: innerCenter)
        ctx.move(to: baseLeft)
        ctx.addLine(to: innerCenter)
        ctx.move(to: baseRight)
        ctx.addLine(to: innerCenter)
        ctx.strokePath()

        // Top specular rim highlight on tile
        ctx.restoreGState()
        ctx.addPath(tilePath)
        ctx.setStrokeColor(CGColor(red: 0.72, green: 0.88, blue: 1.0, alpha: 0.34))
        ctx.setLineWidth(max(1.0, s * 0.012))
        ctx.strokePath()

        return ctx.makeImage()
    }

    public static func makeNSImage(size: CGFloat = 512) -> NSImage {
        let px = max(32, Int(size * 2))
        guard let cg = renderCGImage(pixelSize: px) else {
            return NSImage(size: NSSize(width: size, height: size))
        }
        let img = NSImage(cgImage: cg, size: NSSize(width: size, height: size))
        return img
    }

    public static func pngData(pixelSize: Int) -> Data? {
        guard let cg = renderCGImage(pixelSize: pixelSize) else { return nil }
        let rep = NSBitmapImageRep(cgImage: cg)
        rep.size = NSSize(width: pixelSize, height: pixelSize)
        return rep.representation(using: .png, properties: [:])
    }

    private static func drawGlowingRay(
        in ctx: CGContext,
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
}
