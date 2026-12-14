// Two entry points exercise distinct program headers in the same source.
float4 vs_main(float2 position : POSITION) : SV_Position {
    return float4(position, 0.0, 1.0);
}

float4 ps_main(float4 position : SV_Position) : SV_Target {
    return float4(frac(position.xy * 0.01), 0.25, 1.0);
}
