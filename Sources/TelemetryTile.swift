import SwiftUI

enum TLSMark: CaseIterable {
    case plain, accepted, rejected, unknown
    var symbol: String {
        switch self {
        case .plain: return "lock.open"
        case .accepted: return "checkmark.shield"
        case .rejected: return "xmark.shield"
        case .unknown: return "questionmark.diamond"
        }
    }
    var tone: Color {
        switch self {
        case .plain: return .orange
        case .accepted: return NexusTheme.signal
        case .rejected: return CyberState.failed.tone
        case .unknown: return NexusTheme.muted
        }
    }
    var legend: String {
        switch self {
        case .plain: return "HTTP — unencrypted request"
        case .accepted: return "TLS — certificate accepted by macOS"
        case .rejected: return "TLS — certificate validation failed"
        case .unknown: return "TLS — trust unknown"
        }
    }
}

struct InstrumentIcon: View {
    let symbol: String
    let tint: Color
    var size: CGFloat = 34
    var body: some View {
        ZStack {
            if size >= 24 {
                Circle().fill(RadialGradient(colors:[tint.opacity(0.35),tint.opacity(0.05),NexusTheme.canvas],
                                             center:.topLeading,startRadius:0,endRadius:size))
                Circle().strokeBorder(tint.opacity(0.32))
                Circle().trim(from:0.04,to:0.39).stroke(tint,style:StrokeStyle(lineWidth:1.6,lineCap:.round))
                Circle().trim(from:0.55,to:0.83).stroke(tint.opacity(0.85),lineWidth:1.5)
            }
            Image(systemName:symbol).font(.system(size:size * (size >= 24 ? 0.51 : 0.9),weight:.semibold))
                .foregroundStyle(LinearGradient(colors:[.white,tint,tint],startPoint:.topLeading,endPoint:.bottomTrailing))
                .shadow(color:tint.opacity(0.52),radius:2)
        }.frame(width:size,height:size).accessibilityHidden(true)
    }
}

private struct InstrumentLip: Shape {
    func path(in r:CGRect) -> Path {
        var p = Path()
        p.move(to:.zero)
        p.addLine(to:CGPoint(x:r.width,y:0))
        p.addLine(to:CGPoint(x:r.width-r.height,y:r.height))
        p.addLine(to:CGPoint(x:r.height,y:r.height))
        p.closeSubpath()
        return p
    }
}

struct TelemetryTile: View {
    let title: String
    let symbol: String
    let value: String
    let unit: String
    let tone: Color
    let points: [Double?]
    var ratio: Double? = nil

    private var tint: Color { value == "—" ? NexusTheme.muted : tone }

    var body: some View {
        HStack(spacing:10) {
            InstrumentIcon(symbol:symbol,tint:tint)
            VStack(alignment:.leading,spacing:4) {
                Text(uiText(title)).font(.system(size:12,weight:.medium))
                    .foregroundStyle(NexusTheme.ink.opacity(0.84)).lineLimit(1).minimumScaleFactor(0.8)
                HStack(alignment:.firstTextBaseline,spacing:5) {
                    Text(value).font(.system(size:20,weight:.semibold,design:.monospaced))
                    if value != "—" { Text(unit).font(.system(size:12,design:.monospaced)).foregroundStyle(tint) }
                }.lineLimit(1).minimumScaleFactor(0.76)
            }.layoutPriority(1)
            Spacer(minLength:0)
            if let ratio {
                ZStack {
                    Circle().stroke(tint.opacity(0.16),lineWidth:3)
                    Circle().trim(from:0,to:min(1,max(0,ratio))).stroke(tint,style:StrokeStyle(lineWidth:3,lineCap:.round))
                        .rotationEffect(.degrees(-90)).shadow(color:tint.opacity(0.45),radius:3)
                }.frame(width:31,height:31)
            } else if !points.isEmpty {
                trace.frame(minWidth:28,maxWidth:92).frame(height:28)
            }
        }.padding(.horizontal,13).frame(maxWidth:.infinity,minHeight:78,alignment:.leading)
        .background(LinearGradient(colors:[tint.opacity(0.09),NexusTheme.canvas,tint.opacity(0.035)],startPoint:.topLeading,endPoint:.bottomTrailing))
        .clipShape(RoundedRectangle(cornerRadius:10))
        .overlay {
            RoundedRectangle(cornerRadius:10).strokeBorder(tint.opacity(0.54))
            GeometryReader { geo in
                VStack(spacing:0) {
                    lip
                    Spacer()
                    lip.rotationEffect(.degrees(180))
                }.frame(width:geo.size.width*0.34).frame(maxWidth:.infinity)
            }
        }.accessibilityElement(children:.combine)
    }

    private var lip: some View {
        InstrumentLip().fill(LinearGradient(colors:[tint.opacity(0.08),tint.opacity(0.68),tint.opacity(0.08)],
                                             startPoint:.leading,endPoint:.trailing))
            .overlay(InstrumentLip().stroke(tint.opacity(0.5),lineWidth:0.6))
            .frame(height:4).shadow(color:tint.opacity(0.44),radius:4)
    }

    private var trace: some View {
        Canvas { context,size in
            let peak = max(0.001,points.compactMap { $0 }.max() ?? 0)
            var path = Path()
            var previous: CGPoint?
            for (i,sample) in points.enumerated() {
                guard let sample else { previous = nil; continue }
                let fraction = points.count == 1 ? 1 : CGFloat(i)/CGFloat(points.count-1)
                let x: CGFloat = 2 + (size.width - 4) * fraction
                let y: CGFloat = 2 + (size.height - 4) * CGFloat(1 - sample / peak)
                let point = CGPoint(x:x,y:y)
                if let previous {
                    let mid = (previous.x+point.x)/2
                    path.addCurve(to:point,control1:CGPoint(x:mid,y:previous.y),control2:CGPoint(x:mid,y:point.y))
                } else { path.move(to:point) }
                context.fill(Path(ellipseIn:CGRect(x:point.x-1.6,y:point.y-1.6,width:3.2,height:3.2)),with:.color(tint))
                previous = point
            }
            context.stroke(path,with:.color(tint),lineWidth:1.5)
        }.shadow(color:tint.opacity(0.6),radius:3)
    }
}
