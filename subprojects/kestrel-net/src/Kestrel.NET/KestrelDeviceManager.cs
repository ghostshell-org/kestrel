namespace Kestrel;

public partial class KestrelDeviceManager
{
    internal DeviceManager Manager => _deviceManager;

    public KestrelDeviceManager()
        : this(DeviceManager.New())
    {
    }

    public async Task<KestrelDevice?> FindDevice(DevicePredicate predicate, TimeSpan timeout)
    {
        var predicateHandler = new Internal.DeviceManagerPredicateCallHandler(x => predicate(new KestrelDevice(x)));
        var device = await KestrelRuntime.Invoke(
            ready => Internal.DeviceManager.FindDevice(_deviceManager.Handle.DangerousGetHandle(), predicateHandler.NativeCallback, IntPtr.Zero, (int)timeout.TotalMilliseconds, IntPtr.Zero, ready, IntPtr.Zero),
            _deviceManager.FindDeviceFinish).ConfigureAwait(false);
        return device != null ? new KestrelDevice(device) : null;
    }

    public delegate bool DevicePredicate(KestrelDevice device);
}
