package ebpf

// defaultNodeMaxCaptureBytes is the payload cap a NodeCollector loads its
// programs with when NodeCollectorConfig.MaxCaptureBytes is 0.
const defaultNodeMaxCaptureBytes = 16384

// maxCaptureBytes returns the payload cap a NodeCollector built from c loads
// its programs with: MaxCaptureBytes, or defaultNodeMaxCaptureBytes when it
// is 0.
func (c NodeCollectorConfig) maxCaptureBytes() uint32 {
	if c.MaxCaptureBytes == 0 {
		return defaultNodeMaxCaptureBytes
	}
	return c.MaxCaptureBytes
}
