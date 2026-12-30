namespace Revenant.Agent.Monitoring;

/// <summary>
/// Notices when the packets this PC receives do not reach the sensor. In December 2026 Windows Firewall
/// kept them from it for weeks, and nothing said so: 50,537 connections in five days, and no answer to any.
///
/// The sign is a connection of this PC's that acknowledged something, so there was an answer, while none was
/// seen. A few of those are normal, as when the capture begins in between. Many in a row, without one
/// connection seen from both sides, are not.
/// </summary>
public sealed class IncomingCheck
{
    public const int Enough = 20;

    private int _halfSeen;

    /// <summary>True while the sensor sees only what this PC sends.</summary>
    public bool Hidden { get; private set; }

    public void Add(FlowState flow)
    {
        // What the PC sends to itself never arrives from outside, so it proves nothing either way.
        if (flow.Protocol != 6 || flow.ToItself)
        {
            return;
        }

        if (flow.Established)
        {
            _halfSeen = 0;
            Hidden = false;
        }
        else if (flow is { BwdPackets: 0, Syn: > 0, Ack: > 0 } && ++_halfSeen >= Enough)
        {
            Hidden = true;
        }
    }
}
