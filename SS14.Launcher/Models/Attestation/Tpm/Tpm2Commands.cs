using System;
using System.Threading;

namespace SS14.Launcher.Models.Attestation.Tpm;

public sealed class TpmException(string command, uint responseCode)
    : Exception($"{command} failed: {Tpm2.DescribeResponseCode(responseCode)}")
{
    public string Command { get; } = command;
    public uint ResponseCode { get; } = responseCode;

    /// <summary>Someone set a password on a hierarchy, which we don't know.</summary>
    public bool IsBadAuth => Tpm2.BaseResponseCode(ResponseCode) is 0x0A2 or 0x08E;

    public bool IsBadHandle => Tpm2.BaseResponseCode(ResponseCode) is 0x08B;
}

/// <summary>
/// One entry in a command's authorization area. We never do HMAC sessions, so it's either the empty password or a
/// policy session that has already been satisfied.
/// </summary>
internal readonly record struct TpmAuth(uint Handle)
{
    public static readonly TpmAuth Password = new(Tpm2Commands.TPM_RS_PW);

    public static TpmAuth Policy(uint session) => new(session);
}

internal sealed record CreateResult(
    byte[] Private,
    byte[] Public,
    byte[] CreationData,
    byte[] CreationHash,
    byte[] CreationTicket);

/// <summary>
/// The handful of TPM 2.0 commands we need, straight from part 3 of the spec.
/// Sizes in the results are stripped, so a "Public" is a TPMT_PUBLIC and so on.
/// </summary>
internal static class Tpm2Commands
{
    // ReSharper disable InconsistentNaming
    public const uint TPM_RS_PW = 0x40000009;
    public const uint TPM_RH_OWNER = 0x40000001;
    public const uint TPM_RH_NULL = 0x40000007;
    public const uint TPM_RH_ENDORSEMENT = 0x4000000B;

    private const ushort TPM_ST_NO_SESSIONS = 0x8001;
    private const ushort TPM_ST_SESSIONS = 0x8002;

    private const uint TPM_CC_ActivateCredential = 0x147;
    private const uint TPM_CC_CertifyCreation = 0x14A;
    private const uint TPM_CC_PolicySecret = 0x151;
    private const uint TPM_CC_Create = 0x153;
    private const uint TPM_CC_Load = 0x157;
    private const uint TPM_CC_Quote = 0x158;
    private const uint TPM_CC_FlushContext = 0x165;
    private const uint TPM_CC_CreatePrimary = 0x131;
    private const uint TPM_CC_ReadPublic = 0x173;
    private const uint TPM_CC_StartAuthSession = 0x176;
    private const uint TPM_CC_GetCapability = 0x17A;

    private const uint TPM_CAP_TPM_PROPERTIES = 6;
    private const uint TPM_PT_MANUFACTURER = 0x105;

    private const byte TPM_SE_POLICY = 0x01;
    // ReSharper restore InconsistentNaming

    private const int MaxRetries = 5;

    public static (uint Handle, byte[] Public) CreatePrimary(ITpmTransport tpm, uint hierarchy, byte[] template)
    {
        var rsp = Run(tpm, "CreatePrimary", TPM_CC_CreatePrimary, [hierarchy], [TpmAuth.Password],
            CreateParams(template), responseHandles: 1);

        return (rsp.Handles[0], rsp.Params.ReadSized());
    }

    public static CreateResult Create(ITpmTransport tpm, uint parent, byte[] template)
    {
        var rsp = Run(tpm, "Create", TPM_CC_Create, [parent], [TpmAuth.Password], CreateParams(template));
        var p = rsp.Params;

        var priv = p.ReadSized();
        var pub = p.ReadSized();
        var creationData = p.ReadSized();
        var creationHash = p.ReadSized();

        // TPMT_TK_CREATION: tag, hierarchy, digest. We only ever hand it back.
        var ticket = new TpmWriter().U16(p.ReadU16()).U32(p.ReadU32()).Sized(p.ReadSized()).ToArray();

        return new CreateResult(priv, pub, creationData, creationHash, ticket);
    }

    public static uint Load(ITpmTransport tpm, uint parent, byte[] priv, byte[] pub)
    {
        var param = new TpmWriter().Sized(priv).Sized(pub).ToArray();
        return Run(tpm, "Load", TPM_CC_Load, [parent], [TpmAuth.Password], param, responseHandles: 1).Handles[0];
    }

    /// <returns>The TPMS_ATTEST and the raw TPMT_SIGNATURE over it.</returns>
    public static (byte[] Attest, byte[] Signature) CertifyCreation(
        ITpmTransport tpm,
        uint signKey,
        uint obj,
        byte[] creationHash,
        byte[] creationTicket)
    {
        var param = new TpmWriter()
            .Sized([]) // qualifyingData
            .Sized(creationHash)
            .U16(Tpm2.TPM_ALG_NULL) // inScheme, so the key's own
            .Bytes(creationTicket)
            .ToArray();

        // The object needs no auth, only the signer does.
        var rsp = Run(tpm, "CertifyCreation", TPM_CC_CertifyCreation, [signKey, obj], [TpmAuth.Password], param);
        return (rsp.Params.ReadSized(), ReadSignature(rsp.Params));
    }

    /// <returns>The TPMS_ATTEST and the raw TPMT_SIGNATURE over it.</returns>
    public static (byte[] Attest, byte[] Signature) Quote(ITpmTransport tpm, uint signKey, byte[] nonce, byte[] pcrSelection)
    {
        var param = new TpmWriter()
            .Sized(nonce)
            .U16(Tpm2.TPM_ALG_NULL)
            .Bytes(pcrSelection)
            .ToArray();

        var rsp = Run(tpm, "Quote", TPM_CC_Quote, [signKey], [TpmAuth.Password], param);
        return (rsp.Params.ReadSized(), ReadSignature(rsp.Params));
    }

    /// <summary>
    /// A plain policy session. Unbound and unsalted, which is fine because nothing we do with it needs an HMAC.
    /// </summary>
    public static uint StartPolicySession(ITpmTransport tpm)
    {
        var param = new TpmWriter()
            .Sized(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)) // nonceCaller
            .Sized([]) // encryptedSalt
            .U8(TPM_SE_POLICY)
            .U16(Tpm2.TPM_ALG_NULL) // symmetric
            .U16(Tpm2.TPM_ALG_SHA256) // authHash
            .ToArray();

        var rsp = Run(tpm, "StartAuthSession", TPM_CC_StartAuthSession, [TPM_RH_NULL, TPM_RH_NULL], [], param,
            responseHandles: 1);

        return rsp.Handles[0];
    }

    /// <summary>
    /// Proves we know the auth of <paramref name="authHandle"/> (the empty password) to the policy session.
    /// </summary>
    public static void PolicySecret(ITpmTransport tpm, uint authHandle, uint session)
    {
        var param = new TpmWriter()
            .Sized([]) // nonceTPM
            .Sized([]) // cpHashA
            .Sized([]) // policyRef
            .U32(0) // expiration
            .ToArray();

        Run(tpm, "PolicySecret", TPM_CC_PolicySecret, [authHandle, session], [TpmAuth.Password], param);
    }

    /// <param name="credential"><c>TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET</c>, which is exactly what the server sends.</param>
    public static byte[] ActivateCredential(ITpmTransport tpm, uint key, uint ek, uint ekSession, byte[] credential)
    {
        var rsp = Run(tpm, "ActivateCredential", TPM_CC_ActivateCredential, [key, ek],
            [TpmAuth.Password, TpmAuth.Policy(ekSession)], credential);

        return rsp.Params.ReadSized();
    }

    /// <summary>
    /// Four ASCII characters packed into a u32, like "INTC" or "AMD\0".
    /// </summary>
    public static uint GetManufacturer(ITpmTransport tpm)
    {
        var param = new TpmWriter().U32(TPM_CAP_TPM_PROPERTIES).U32(TPM_PT_MANUFACTURER).U32(1).ToArray();
        var p = Run(tpm, "GetCapability", TPM_CC_GetCapability, [], [], param).Params;

        p.ReadU8(); // moreData
        p.ReadU32(); // capability
        if (p.ReadU32() == 0 || p.ReadU32() != TPM_PT_MANUFACTURER)
            throw new FormatException("GetCapability didn't return the manufacturer");

        return p.ReadU32();
    }

    /// <returns>The TPMT_PUBLIC, or null if there's nothing at that handle.</returns>
    public static byte[]? ReadPublic(ITpmTransport tpm, uint handle)
    {
        try
        {
            return Run(tpm, "ReadPublic", TPM_CC_ReadPublic, [handle], [], []).Params.ReadSized();
        }
        catch (TpmException e) when (e.IsBadHandle)
        {
            return null;
        }
    }

    /// <summary>
    /// Best effort. The resource manager cleans up after us anyway when we close it.
    /// </summary>
    public static void Flush(ITpmTransport tpm, uint handle)
    {
        try
        {
            Run(tpm, "FlushContext", TPM_CC_FlushContext, [], [], new TpmWriter().U32(handle).ToArray());
        }
        catch (Exception e) when (e is TpmException or TpmTransportException)
        {
            // Oh well.
        }
    }

    private static byte[] CreateParams(byte[] template)
    {
        return new TpmWriter()
            .U16(4).U16(0).U16(0) // TPM2B_SENSITIVE_CREATE, no auth and no data
            .Sized(template)
            .Sized([]) // outsideInfo
            .U32(0) // creationPCR, none
            .ToArray();
    }

    private static byte[] ReadSignature(TpmReader reader)
    {
        var alg = reader.ReadU16();
        if (alg is not (0x0014 or 0x0016)) // RSASSA, RSAPSS
            throw new FormatException($"Unexpected signature algorithm 0x{alg:X4}");

        return new TpmWriter().U16(alg).U16(reader.ReadU16()).Sized(reader.ReadSized()).ToArray();
    }

    private sealed record Response(uint[] Handles, TpmReader Params);

    private static Response Run(
        ITpmTransport tpm,
        string name,
        uint code,
        uint[] handles,
        TpmAuth[] auths,
        byte[] parameters,
        int responseHandles = 0)
    {
        var body = new TpmWriter();
        foreach (var handle in handles)
        {
            body.U32(handle);
        }

        if (auths.Length > 0)
        {
            var area = new TpmWriter();
            foreach (var auth in auths)
            {
                // handle, nonceCaller, attributes, hmac. All empty, see TpmAuth.
                area.U32(auth.Handle).Sized([]).U8(0).Sized([]);
            }

            body.U32((uint)area.Length).Bytes(area.ToArray());
        }

        body.Bytes(parameters);

        var bodyBytes = body.ToArray();
        var command = new TpmWriter()
            .U16(auths.Length > 0 ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS)
            .U32((uint)(10 + bodyBytes.Length))
            .U32(code)
            .Bytes(bodyBytes)
            .ToArray();

        for (var attempt = 0;; attempt++)
        {
            var rsp = tpm.Submit(command);
            var reader = new TpmReader(rsp);
            var tag = reader.ReadU16();
            var size = reader.ReadU32();
            var rc = reader.ReadU32();

            // Busy, try again in a bit. Mostly happens right after boot.
            if (rc is 0x908 or 0x90A or 0x922 && attempt < MaxRetries)
            {
                Thread.Sleep(50 << attempt);
                continue;
            }

            if (rc != 0)
                throw new TpmException(name, rc);

            if (size != rsp.Length)
                throw new FormatException($"{name}: response says {size} bytes, got {rsp.Length}");

            var outHandles = new uint[responseHandles];
            for (var i = 0; i < responseHandles; i++)
            {
                outHandles[i] = reader.ReadU32();
            }

            if (tag != TPM_ST_SESSIONS)
                return new Response(outHandles, reader);

            var paramSize = reader.ReadU32();
            if (paramSize > reader.Remaining)
                throw new FormatException($"{name}: parameters run past the end of the response");

            var start = rsp.Length - reader.Remaining;
            return new Response(outHandles, new TpmReader(rsp, start, start + (int)paramSize));
        }
    }
}
