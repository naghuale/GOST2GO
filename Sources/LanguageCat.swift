import SwiftUI

// Static vector artwork in the sidebar's 174 × 142 point coordinate system.
// The two interactive stars and the animated lightning bolt are separate layers.
struct LanguageCat: View, Equatable {
    private let outline = Color(red:0.29,green:0.42,blue:0.52)
    private let shade = Color(red:0.68,green:0.79,blue:0.86)

    var body: some View {
        Canvas { context, _ in
            for side in [1.0,-1.0] {
                var c = context
                c.translateBy(x:87,y:0)
                c.scaleBy(x:side,y:1)
                drawHalf(&c)
            }
            var c = context
            c.translateBy(x:87,y:0)
            drawFace(&c)
        }.frame(width:174,height:142).allowsHitTesting(false).accessibilityHidden(true)
    }

    private func drawHalf(_ c: inout GraphicsContext) {
        let red = Color(red:0.92,green:0.19,blue:0.23)
        let wine = Color(red:0.42,green:0.055,blue:0.11)
        func paint(_ path:Path, _ colors:[Color], _ border:Color) {
            let b = path.boundingRect
            c.fill(path,with:.linearGradient(Gradient(colors:colors),startPoint:CGPoint(x:b.midX,y:b.minY),endPoint:CGPoint(x:b.midX,y:b.maxY)))
            c.stroke(path,with:.color(border),lineWidth:0.85)
        }
        let cape = Path { p in
            p.move(to:.init(x:0,y:63))
            p.addLine(to:.init(x:23,y:63))
            p.addCurve(to:.init(x:44,y:122),control1:.init(x:29,y:92),control2:.init(x:61,y:109))
            p.addCurve(to:.init(x:0,y:118),control1:.init(x:40,y:108),control2:.init(x:27,y:124))
        }
        paint(cape,[wine,red,wine],wine)
        let fold = Path { p in
            p.move(to:.init(x:26,y:75))
            p.addQuadCurve(to:.init(x:44,y:122),control:.init(x:50,y:108))
            p.addQuadCurve(to:.init(x:26,y:75),control:.init(x:57,y:113))
        }
        c.fill(fold,with:.color(.white.opacity(0.22)))
        if c.transform.a > 0 {
            let tail = Path { p in
                p.move(to:.init(x:19,y:100))
                p.addCurve(to:.init(x:46,y:93),control1:.init(x:38,y:111),control2:.init(x:40,y:94))
                p.addCurve(to:.init(x:54,y:98),control1:.init(x:51,y:87),control2:.init(x:56,y:92))
                p.addQuadCurve(to:.init(x:18,y:111),control:.init(x:46,y:117))
            }
            paint(tail,[.white,.white,shade],outline)
        }
        let arm = Path { p in
            p.move(to:.init(x:17,y:66))
            p.addCurve(to:.init(x:45,y:68),control1:.init(x:26,y:64),control2:.init(x:34,y:74))
            p.addCurve(to:.init(x:52,y:78),control1:.init(x:53,y:61),control2:.init(x:60,y:76))
            p.addQuadCurve(to:.init(x:16,y:82),control:.init(x:32,y:88))
        }
        paint(arm,[.white,.white,shade],outline)
        c.fill(Path(ellipseIn:CGRect(x:45,y:70,width:6,height:6)),with:.color(.pink.opacity(0.26)))
        let body = Path { p in
            p.move(to:.init(x:-0.6,y:65))
            p.addLine(to:.init(x:18,y:65))
            p.addCurve(to:.init(x:17,y:126),control1:.init(x:30,y:96),control2:.init(x:28,y:108))
            p.addCurve(to:.init(x:4,y:117),control1:.init(x:17,y:141),control2:.init(x:2,y:139))
            p.addQuadCurve(to:.init(x:-0.6,y:117),control:.init(x:2,y:118))
        }
        paint(body,[.white,.white,shade,.white],outline)
        let scarf = Path { p in
            p.move(to:.init(x:0,y:67))
            p.addQuadCurve(to:.init(x:28,y:66),control:.init(x:19,y:72))
            p.addQuadCurve(to:.init(x:20,y:60),control:.init(x:27,y:60))
            p.addLine(to:.init(x:0,y:62))
            p.move(to:.init(x:0,y:68))
            p.addQuadCurve(to:.init(x:12,y:78),control:.init(x:9,y:67))
            p.addQuadCurve(to:.init(x:0,y:68),control:.init(x:3,y:78))
        }
        paint(scarf,[red,wine,red],wine)
        let head = Path { p in
            p.move(to:.init(x:-0.6,y:16))
            p.addQuadCurve(to:.init(x:11,y:17),control:.init(x:6,y:15))
            p.addCurve(to:.init(x:29,y:33),control1:.init(x:28,y:2),control2:.init(x:33,y:3))
            p.addQuadCurve(to:.init(x:35,y:44),control:.init(x:31,y:41))
            p.addLine(to:.init(x:33,y:45))
            p.addLine(to:.init(x:35,y:48))
            p.addCurve(to:.init(x:-0.6,y:66),control1:.init(x:31,y:60),control2:.init(x:16,y:66))
        }
        paint(head,[.white,.white,.white,shade],outline)
        let ear = Path { p in
            p.move(to:.init(x:16,y:20))
            p.addQuadCurve(to:.init(x:27,y:28),control:.init(x:29,y:3))
            p.addQuadCurve(to:.init(x:21,y:21),control:.init(x:25,y:23))
            p.addLine(to:.init(x:23,y:20))
            p.addQuadCurve(to:.init(x:16,y:20),control:.init(x:21,y:18))
        }
        c.fill(ear,with:.color(.pink.opacity(0.34)))
        let blush = CGPoint(x:19,y:47)
        c.fill(Path(ellipseIn:CGRect(x:12,y:42,width:14,height:10)),with:.radialGradient(Gradient(colors:[.pink.opacity(0.33),.clear]),center:blush,startRadius:0,endRadius:6))
        let lines = Path { p in
            p.move(to:.init(x:12,y:30))
            p.addQuadCurve(to:.init(x:16,y:30),control:.init(x:14,y:28.5))
            p.move(to:.init(x:0,y:46))
            p.addCurve(to:.init(x:6,y:49),control1:.init(x:0,y:51),control2:.init(x:4,y:52))
            for i in -1...1 {
                p.move(to:.init(x:26,y:48+CGFloat(i)*3))
                p.addLine(to:.init(x:38,y:48+CGFloat(i)*5))
            }
        }
        c.stroke(lines,with:.color(outline),style:StrokeStyle(lineWidth:0.95,lineCap:.round))
    }

    private func drawFace(_ c:inout GraphicsContext) {
        c.fill(Path(ellipseIn:CGRect(x:-2.6,y:44,width:5.2,height:3.2)),with:.color(.pink.opacity(0.65)))
        c.fill(Path(ellipseIn:CGRect(x:-3.5,y:64,width:7,height:7)),with:.color(.red))
        c.fill(Path(ellipseIn:CGRect(x:-1.6,y:65,width:3,height:2)),with:.color(.white.opacity(0.55)))
        for r in [14.0,17] {
            c.stroke(Path(ellipseIn:CGRect(x:-r,y:95-r,width:2*r,height:2*r)),with:.color(.teal.opacity(0.36)),style:StrokeStyle(lineWidth:1,dash:[8,2,2,3]))
        }
    }
}

// The same clock drives the orbits and the two short interaction effects.
struct CatPose {
    let time: Double
    let blink: Double
    let flash: Double
    let pulse: Double

    init(now:Double, hover:Double?, choice:Double?, moving:Bool) {
        time = moving ? now.truncatingRemainder(dividingBy:6) : 0
        let t = moving ? max(0,now - (hover ?? (now - 1))) : 1
        blink = max(0,min(1,t/0.10,(0.32-t)/0.16))
        let u = moving ? max(0,now - (choice ?? (now - 1))) : 1
        flash = max(0,min(1,u/0.10,(0.85-u)/0.65))
        pulse = moving ? 0.5 + 0.5 * cos(time * .pi) : 0.6
    }
}

struct CatScene: View {
    let pose: CatPose
    private let cyan = NexusTheme.accent

    var body: some View {
        ZStack {
            Canvas { c, _ in
                let center = CGPoint(x:87,y:71)
                let halo = Path(ellipseIn:CGRect(x:7,y:-9,width:160,height:160))
                let light = cyan.opacity(0.17 + pose.pulse*0.08 + pose.flash*0.22)
                c.fill(halo,with:.radialGradient(Gradient(colors:[light,.clear]),center:center,startRadius:20,endRadius:80))
                for (i,r) in [48.0,60,68].enumerated() {
                    let ring = Path(ellipseIn:CGRect(x:87-r,y:71-r,width:r*2,height:r*2))
                    let tint = i == 1 ? Color.mint : cyan
                    let direction = i == 1 ? -1.0 : 1.0
                    let angle = Double(i)*1.2 + direction * pose.time * .pi / 3
                    let glow = 0.27 + 0.14*cos(2*angle) + 0.3*pose.flash
                    c.stroke(ring,with:.color(tint.opacity(glow)),style:StrokeStyle(lineWidth:0.85,dash:i == 1 ? [3,4] : []))
                    for shift in [0.0,Double.pi] {
                        let head = angle + shift
                        for step in 0..<6 {
                            let a = head - direction * Double(step)*0.065
                            let b = a - direction*0.068
                            var trail = Path()
                            trail.addArc(center:center,radius:r,startAngle:.radians(b),endAngle:.radians(a),clockwise:direction < 0)
                            c.stroke(trail,with:.color(tint.opacity(0.76 - Double(step)*0.13)),lineWidth:1.55)
                        }
                        let x = 87 + r*cos(head), y = 71 + r*sin(head)
                        let spot = Path(ellipseIn:CGRect(x:x-8,y:y-8,width:16,height:16))
                        c.fill(spot,with:.radialGradient(Gradient(colors:[tint,.clear]),center:.init(x:x,y:y),startRadius:1,endRadius:8))
                        c.fill(Path(ellipseIn:CGRect(x:x-1.6,y:y-1.6,width:3.2,height:3.2)),with:.color(.white))
                    }
                }
            }
            LanguageCat().equatable()
            Canvas { c, _ in
                for x in [73.0,101] {
                    let ink = Color(red:0.05,green:0.12,blue:0.19)
                    let h = 11 * (1 - pose.blink)
                    if h < 2 {
                        var lid = Path()
                        lid.move(to:.init(x:x-5,y:42))
                        lid.addQuadCurve(to:.init(x:x+5,y:42),control:.init(x:x,y:38))
                        c.stroke(lid,with:.color(ink),style:StrokeStyle(lineWidth:1.7,lineCap:.round))
                    } else {
                        let top = 40.5 - h/2
                        let eye = Path(ellipseIn:CGRect(x:x-5,y:top,width:10,height:h))
                        c.fill(eye,with:.linearGradient(Gradient(colors:[ink,.teal]),startPoint:.init(x:x,y:top),endPoint:.init(x:x,y:top+h)))
                        c.stroke(eye,with:.color(ink.opacity(0.65)),lineWidth:0.8)
                        c.fill(Path(ellipseIn:CGRect(x:x-3,y:top+0.12*h,width:3.2,height:h*0.3)),with:.color(.white))
                        c.fill(Path(ellipseIn:CGRect(x:x+1,y:top+0.62*h,width:1.8,height:h*0.16)),with:.color(cyan))
                    }
                }
            }
            bolt.position(x:87,y:95)
        }.frame(width:174,height:142).allowsHitTesting(false).accessibilityHidden(true)
    }

    private var bolt: some View {
        let f = pose.flash
        return ZStack {
            if f > 0 {
                Circle().fill(RadialGradient(colors:[cyan,.clear],center:.center,startRadius:4,endRadius:26))
                    .opacity(f).frame(width:54,height:54)
                Circle().stroke(cyan.opacity(f),lineWidth:1.2).frame(width:36,height:36).scaleEffect(1.6-0.6*f)
            }
            Image(systemName:"bolt.fill")
                .font(.system(size:25,weight:.bold))
                .foregroundStyle(LinearGradient(colors:[cyan,.blue], startPoint:.top, endPoint:.bottom))
                .overlay { Image(systemName:"bolt.fill").font(.system(size:25,weight:.bold)).foregroundStyle(.white).opacity(f) }
                .shadow(color:cyan.opacity(min(1,0.35 + pose.pulse*0.65 + f)),radius:2 + pose.pulse*5 + f*6)
                .opacity(min(1,0.72 + pose.pulse*0.28 + f))
                .scaleEffect(1 + 0.19*f)
        }.frame(width:56,height:56)
    }
}
