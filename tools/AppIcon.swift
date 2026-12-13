import AppKit

// Render each scale directly so the lightning stays legible at Finder list size.
let folder = URL(fileURLWithPath: CommandLine.arguments[1])
func render(_ pixels: Int, _ name: String) throws {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let ctx = NSGraphicsContext(bitmapImageRep: bitmap)!.cgContext
    let scale = CGFloat(pixels) / 1024
    ctx.translateBy(x: 0, y: CGFloat(pixels))
    ctx.scaleBy(x: scale, y: -scale)
    let space = CGColorSpaceCreateDeviceRGB()
    func rgb(_ hex: Int, _ alpha: CGFloat = 1) -> CGColor {
        CGColor(colorSpace: space, components: [CGFloat(hex >> 16)/255, CGFloat((hex >> 8)&255)/255, CGFloat(hex&255)/255, alpha])!
    }
    let center = CGPoint(x: 512, y: 512)
    let plate = CGPath(roundedRect: CGRect(x: 100,y: 100,width: 824,height: 824),
                       cornerWidth: 188, cornerHeight: 188, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0,height: -10), blur: 20, color: rgb(0,0.5))
    ctx.addPath(plate); ctx.setFillColor(rgb(0x050911)); ctx.fillPath()
    ctx.restoreGState()
    ctx.addPath(plate); ctx.clip()
    let base = CGGradient(colorsSpace: space, colors: [rgb(0x125367),rgb(0x092132),rgb(0x050911)] as CFArray, locations: [0,0.56,1])!
    ctx.drawRadialGradient(base, startCenter: CGPoint(x: 398,y: 336), startRadius: 0,
                           endCenter: center, endRadius: 540, options: [.drawsAfterEndLocation])
    ctx.addPath(plate); ctx.setStrokeColor(rgb(0x77edff,0.32)); ctx.setLineWidth(10); ctx.strokePath()
    if pixels >= 128 {
        ctx.setLineWidth(2); ctx.setStrokeColor(rgb(0x48edf6,0.09))
        for x in stride(from: 128, to: 920, by: 64) {
            ctx.move(to: CGPoint(x:x,y:100)); ctx.addLine(to: CGPoint(x:x,y:924))
            ctx.move(to: CGPoint(x:100,y:x)); ctx.addLine(to: CGPoint(x:924,y:x))
        }
        ctx.strokePath()
        ctx.saveGState()
        ctx.translateBy(x:512,y:512)
        for i in 0..<120 {
            ctx.setStrokeColor(rgb(0x55eaff, i%10 == 0 ? 0.6 : 0.27))
            ctx.setLineWidth(i%10 == 0 ? 4 : 2)
            ctx.move(to: CGPoint(x:0,y:-332)); ctx.addLine(to: CGPoint(x:0,y:i%10 == 0 ? -352 : -341))
            ctx.strokePath(); ctx.rotate(by: .pi/60)
        }
        ctx.restoreGState()
    }
    ctx.translateBy(x: 152,y: 152); ctx.scaleBy(x:18,y:18)
    ctx.setShadow(offset:.zero, blur: CGFloat(pixels)*0.024, color:rgb(0x00e5ff,0.82))
    ctx.setStrokeColor(rgb(0x00e5ff)); ctx.setLineWidth(pixels <= 32 ? 3.8 : 3)
    for start in [0.0,Double.pi] {
        ctx.addArc(center: CGPoint(x:20,y:20),radius:15,startAngle:start,endAngle:start+2.4,clockwise:false)
        ctx.strokePath()
    }
    let bolt = CGMutablePath()
    bolt.addLines(between:[CGPoint(x:37,y:1),CGPoint(x:11,y:21),CGPoint(x:20,y:21),
                           CGPoint(x:4,y:39),CGPoint(x:30,y:17),CGPoint(x:21,y:17)])
    bolt.closeSubpath()
    ctx.addPath(bolt); ctx.setFillColor(rgb(0x78fbff)); ctx.fillPath()
    ctx.addPath(bolt); ctx.clip()
    let light = CGGradient(colorsSpace:space, colors:[rgb(0xffffff),rgb(0x82fbff),rgb(0x14daca)] as CFArray,locations:nil)!
    ctx.drawLinearGradient(light,start:CGPoint(x:24,y:4),end:CGPoint(x:16,y:36),options:[.drawsBeforeStartLocation,.drawsAfterEndLocation])
    try bitmap.representation(using:.png,properties:[:])!.write(to:folder.appendingPathComponent(name))
}
for size in [16,32,128,256,512] {
    for factor in [1,2] {
        let suffix = factor == 2 ? "@2x" : ""
        try render(size*factor,"icon_\(size)x\(size)\(suffix).png")
    }
}
// ICNS image records contain a four-byte type and a big-endian size including the header.
func record(_ type: String, _ payload: Data) -> Data {
    var length = UInt32(payload.count + 8).bigEndian
    return Data(type.utf8) + withUnsafeBytes(of: &length) { Data($0) } + payload
}
var records = Data()
for (size,standard,retina) in [(16,"icp4","ic11"),(32,"icp5","ic12"),(128,"ic07","ic13"),
                              (256,"ic08","ic14"),(512,"ic09","ic10")] {
    for (suffix,kind) in [("",standard),("@2x",retina)] {
        let path = folder.appendingPathComponent("icon_\(size)x\(size)\(suffix).png")
        records.append(record(kind, try Data(contentsOf:path)))
    }
}
let output = URL(fileURLWithPath: CommandLine.arguments[2])
try record("icns",records).write(to:output,options:.atomic)
guard let image = NSImage(contentsOf: output), image.representations.contains(where: { $0.pixelsWide == 1024 }) else {
    fatalError("Missing high-resolution icon")
}
