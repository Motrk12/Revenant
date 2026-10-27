namespace Revenant.Agent.Monitoring;

/// <summary>
/// Turns a finished <see cref="FlowState"/> into the 83-value CIC-IDS2017 feature vector the network
/// model reads, in the exact order of ml/artifacts/network/model_card.json's feature_columns. The
/// definitions follow CICFlowMeter (the tool the training data was produced with): times in
/// microseconds, packet lengths as L4 payload bytes, header length as IP+transport bytes, sample
/// standard deviation.
///
/// Pure and deterministic, so it is unit-tested directly. Perfect parity with CICFlowMeter is not
/// achievable from live packets alone (its bulk/subflow/active definitions have known quirks), so
/// live scores are a guide; the held-out dataset replay remains the exact benchmark.
/// </summary>
public sealed class FlowFeatureExtractor
{
    public const int FeatureCount = 83;

    /// <summary>The 83 features in model order. Each infinity/NaN becomes -1.0, the sentinel the ml
    /// package's cicids.clean_features applies, so the vector is always finite and JSON-safe.</summary>
    public double[] Extract(FlowState f)
    {
        f.Seal();
        double durationMicros = f.DurationMicros;
        double durationSec = durationMicros / 1_000_000.0;
        long totalPackets = f.FwdPackets + f.BwdPackets;
        long totalPayload = f.FwdPayloadBytes + f.BwdPayloadBytes;
        double perSec(double n) => durationSec > 0 ? n / durationSec : double.PositiveInfinity;
        double sub(double n) => f.SubflowCount > 0 ? n / f.SubflowCount : 0.0;

        var v = new double[FeatureCount];
        var i = 0;
        v[i++] = f.DestinationPort;                                  // Dst Port
        v[i++] = f.Protocol;                                         // Protocol
        v[i++] = durationMicros;                                     // Flow Duration
        v[i++] = f.FwdPackets;                                       // Total Fwd Packet
        v[i++] = f.BwdPackets;                                       // Total Bwd packets
        v[i++] = f.FwdPayloadBytes;                                  // Total Length of Fwd Packet
        v[i++] = f.BwdPayloadBytes;                                  // Total Length of Bwd Packet
        v[i++] = f.FwdPktLen.MaxOrZero;                              // Fwd Packet Length Max
        v[i++] = f.FwdPktLen.MinOrZero;                              // Fwd Packet Length Min
        v[i++] = f.FwdPktLen.Mean;                                   // Fwd Packet Length Mean
        v[i++] = f.FwdPktLen.Std;                                    // Fwd Packet Length Std
        v[i++] = f.BwdPktLen.MaxOrZero;                              // Bwd Packet Length Max
        v[i++] = f.BwdPktLen.MinOrZero;                              // Bwd Packet Length Min
        v[i++] = f.BwdPktLen.Mean;                                   // Bwd Packet Length Mean
        v[i++] = f.BwdPktLen.Std;                                    // Bwd Packet Length Std
        v[i++] = perSec(totalPayload);                              // Flow Bytes/s
        v[i++] = perSec(totalPackets);                              // Flow Packets/s
        v[i++] = f.FlowIat.Mean;                                     // Flow IAT Mean
        v[i++] = f.FlowIat.Std;                                      // Flow IAT Std
        v[i++] = f.FlowIat.MaxOrZero;                                // Flow IAT Max
        v[i++] = f.FlowIat.MinOrZero;                                // Flow IAT Min
        v[i++] = f.FwdIat.Sum;                                       // Fwd IAT Total
        v[i++] = f.FwdIat.Mean;                                      // Fwd IAT Mean
        v[i++] = f.FwdIat.Std;                                       // Fwd IAT Std
        v[i++] = f.FwdIat.MaxOrZero;                                 // Fwd IAT Max
        v[i++] = f.FwdIat.MinOrZero;                                 // Fwd IAT Min
        v[i++] = f.BwdIat.Sum;                                       // Bwd IAT Total
        v[i++] = f.BwdIat.Mean;                                      // Bwd IAT Mean
        v[i++] = f.BwdIat.Std;                                       // Bwd IAT Std
        v[i++] = f.BwdIat.MaxOrZero;                                 // Bwd IAT Max
        v[i++] = f.BwdIat.MinOrZero;                                 // Bwd IAT Min
        v[i++] = f.FwdPsh;                                           // Fwd PSH Flags
        v[i++] = f.BwdPsh;                                           // Bwd PSH Flags
        v[i++] = f.FwdUrg;                                           // Fwd URG Flags
        v[i++] = f.BwdUrg;                                           // Bwd URG Flags
        v[i++] = f.FwdRst;                                           // Fwd RST Flags
        v[i++] = f.BwdRst;                                           // Bwd RST Flags
        v[i++] = f.FwdHeaderBytes;                                   // Fwd Header Length
        v[i++] = f.BwdHeaderBytes;                                   // Bwd Header Length
        v[i++] = perSec(f.FwdPackets);                              // Fwd Packets/s
        v[i++] = perSec(f.BwdPackets);                              // Bwd Packets/s
        v[i++] = f.AllPktLen.MinOrZero;                              // Packet Length Min
        v[i++] = f.AllPktLen.MaxOrZero;                              // Packet Length Max
        v[i++] = f.AllPktLen.Mean;                                   // Packet Length Mean
        v[i++] = f.AllPktLen.Std;                                    // Packet Length Std
        v[i++] = f.AllPktLen.Std * f.AllPktLen.Std;                  // Packet Length Variance
        v[i++] = f.Fin;                                             // FIN Flag Count
        v[i++] = f.Syn;                                             // SYN Flag Count
        v[i++] = f.Rst;                                             // RST Flag Count
        v[i++] = f.Psh;                                             // PSH Flag Count
        v[i++] = f.Ack;                                             // ACK Flag Count
        v[i++] = f.Urg;                                             // URG Flag Count
        v[i++] = f.Cwr;                                             // CWR Flag Count
        v[i++] = f.Ece;                                             // ECE Flag Count
        v[i++] = f.FwdPackets > 0 ? (double)f.BwdPackets / f.FwdPackets : 0.0;  // Down/Up Ratio
        v[i++] = totalPackets > 0 ? (double)totalPayload / totalPackets : 0.0;  // Average Packet Size
        v[i++] = f.FwdPktLen.Mean;                                   // Fwd Segment Size Avg
        v[i++] = f.BwdPktLen.Mean;                                   // Bwd Segment Size Avg
        v[i++] = f.FwdBulk.BytesPerBulk;                             // Fwd Bytes/Bulk Avg
        v[i++] = f.FwdBulk.PacketsPerBulk;                           // Fwd Packet/Bulk Avg
        v[i++] = f.FwdBulk.BulkRate;                                 // Fwd Bulk Rate Avg
        v[i++] = f.BwdBulk.BytesPerBulk;                             // Bwd Bytes/Bulk Avg
        v[i++] = f.BwdBulk.PacketsPerBulk;                           // Bwd Packet/Bulk Avg
        v[i++] = f.BwdBulk.BulkRate;                                 // Bwd Bulk Rate Avg
        v[i++] = sub(f.FwdPackets);                                  // Subflow Fwd Packets
        v[i++] = sub(f.FwdPayloadBytes);                            // Subflow Fwd Bytes
        v[i++] = sub(f.BwdPackets);                                  // Subflow Bwd Packets
        v[i++] = sub(f.BwdPayloadBytes);                            // Subflow Bwd Bytes
        v[i++] = f.FwdInitWin < 0 ? 0 : f.FwdInitWin;               // FWD Init Win Bytes
        v[i++] = f.BwdInitWin;                                       // Bwd Init Win Bytes (-1 if no bwd packet, as in the dataset)
        v[i++] = f.FwdActDataPkts;                                   // Fwd Act Data Pkts
        v[i++] = f.FwdMinSegment == int.MaxValue ? 0 : f.FwdMinSegment;  // Fwd Seg Size Min
        v[i++] = f.Active.Mean;                                      // Active Mean
        v[i++] = f.Active.Std;                                       // Active Std
        v[i++] = f.Active.MaxOrZero;                                 // Active Max
        v[i++] = f.Active.MinOrZero;                                 // Active Min
        v[i++] = f.Idle.Mean;                                        // Idle Mean
        v[i++] = f.Idle.Std;                                         // Idle Std
        v[i++] = f.Idle.MaxOrZero;                                   // Idle Max
        v[i++] = f.Idle.MinOrZero;                                   // Idle Min
        v[i++] = f.IcmpCode;                                         // ICMP Code
        v[i++] = f.IcmpType;                                         // ICMP Type
        v[i++] = f.Protocol == 6 ? durationMicros : 0;              // Total TCP Flow Time

        for (var k = 0; k < v.Length; k++)
        {
            if (double.IsNaN(v[k]) || double.IsInfinity(v[k])) v[k] = -1.0;
        }

        return v;
    }
}
