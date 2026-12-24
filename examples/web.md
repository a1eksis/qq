# WebGL2 and Web Audio in qq

[The waveform example](web_wave.qq) renders 512 samples of a 440 Hz sine wave offline, sends those samples to a vertex shader and redraws after context loss. Press **Play A4** to hear a longer note. Run these commands from the repository root and open [localhost:8000](http://127.0.0.1:8000/).

```sh
mkdir -p target
qq build -t web --release --verify-output -o target/wave examples/web_wave.qq
python3 -m http.server 8000 --bind 127.0.0.1 --directory target/wave
```

The compiler emits the bindings reached by the program, including its exports. The Node runner can exercise unavailable paths. Use a browser to test rendering, audio and gestures.

## Choose a presentation path

| Input | Start with |
| --- | --- |
| A software framebuffer | `web.gl_blit(canvas, &fb)` or `web.gl_blit_rgba(canvas, pixels, w, h)` |
| Shaders, textures or geometry | `webgl.open(canvas)` and the [WebGL2 methods](../std/webgl.qq) |
| A UI draw list | A managed `web.surface` with WebGPU and Canvas2D fallback, as in [web_ui.qq](web_ui.qq) |

Use a dedicated `web.node(web.body(), "canvas")` for WebGL2. The browser fixes its context type and attributes on first acquisition. Use a new canvas to change them. Keep one owner of the GL state.

The blitter takes packed top-down RGBA8 rows, four bytes per pixel. Choose the alpha mode before the first frame.

| Pixel data | Initialization |
| --- | --- |
| Opaque | Optional `web.gl_init(canvas)` |
| Straight RGBA, such as half-opacity red `[255, 0, 0, 128]` | `web.gl_init(canvas, true)` |
| Premultiplied RGBA, such as `[128, 0, 0, 128]` | `web.gl_init_premultiplied(canvas)` |

Use premultiplied mode for a transparent layer drawn with `fb.clear(0)` and `fb.rasterize(&dl)`. Pass straight colors to the draw list. The rasterizer multiplies RGB by coverage and opacity as it draws. A clear writes the supplied bytes verbatim. Choosing straight mode for a premultiplied layer darkens translucent edges.

A true result from a blit means submission succeeded. GPU completion is asynchronous. Retry after context restoration and call `web.gl_release(canvas)` when done.

If only part of the image changed, call `web.gl_blit_rect(canvas, &fb, x, y, w, h)` or `web.gl_blit_rgba_rect(canvas, pixels, width, height, x, y, w, h)`. Always pass the **complete framebuffer**. The rectangle starts at the top left of the changed area and must be nonempty and inside the image. Include every change since the last successful submission, including the previous location of a moving object. Use a full blit if you lose track.

The first submission, a new image size, or recovery after context loss uploads the whole image. Subsequent updates transfer just those rows and columns using the original row stride. Each call draws the complete texture, so this works with the default nonpersistent drawing buffer. Measure on your target device. Software rendering can be faster with a full upload.

## Own a WebGL2 context

Import `std/webgl` and `std/webgl_const as gl`. The latter contains the [WebGL constants](../std/webgl_const.qq). `open` requests alpha, depth, antialiasing and premultiplied alpha. With `open_with`, omitted boolean fields in `webgl.Options` are false. After resizing, set the viewport explicitly.

- Check shader and program status and read the log on failure. A returned `Buf` belongs to the caller, so write `use log = g.get_shader_info_log(shader)`. Check `g.get_error()` at setup and diagnostic boundaries. Reading back pixels or querying state can stall the GPU.
- Pass numeric slices to `buffer_data`, `buffer_sub_data` and `get_buffer_sub_data`. Other element types trap. Offsets into buffers are bytes. For pixel transfers, match both the address alignment and byte length to the pixel type and account for row padding. Use the `_offset` forms with pixel buffers or the `_element` forms with a canvas, image or video.
- Enums use `word`. Cast explicitly for signed arguments such as `gl.NEAREST as i32`. Check signed attribute locations for a negative result before converting them to `word`. Use the `_json` queries for strings, arrays and objects, for example `g.get_parameter_json(gl.VERSION)`. Separate lists of uniform or varying names with NUL.
- Delete objects on their owning context. Pass a zero handle such as `webgl.Program{}` to unbind where WebGL accepts null. On context loss, discard object handles. Recreate resources in `on_restored` and reacquire uniform locations after linking. Call `g.release()` to remove callbacks and free the remaining qq-owned resources. Reopening the same canvas can retain GL state such as scissor testing and unpack alignment.

Both WebGL APIs refresh nonempty drawing buffers before a restoration callback. This lets Firefox display the next frame even if the context was lost during a resize. A DOM observer may see two changes to the canvas width. The final attribute is preserved.

See [the graphics checks](../bench/web_graphics.qq) for draw calls, readback, transform feedback and recovery. The bindings follow the [WebGL2 core API](https://registry.khronos.org/webgl/specs/latest/2.0/) with typed qq arguments. `get_extension` can enable an extension. Extension-specific methods and arbitrary JavaScript image sources have no generic bridge.

## Play or render sound

For feedback from a button, call `web.tone(440, 350, 0.1)`. The arguments are hertz, milliseconds and volume. The default volume is 0.15, clamped to 0 through 1. Frequency must be positive and below half the sample rate after rounding to `f32`. Duration must exceed one sample frame. The first gesture may only start the audio context. A false result means no note was scheduled. Missed notes never replay. Up to eight notes can overlap. `web.stop_tones()` closes their shared context.

For a graph, import `std/webaudio as audio`. See [the bindings](../std/webaudio.qq) and [the sound checks](../bench/web_sound.qq).

- Call `audio.open()` or `audio.open_with(opts)` during a gesture. Use `state()` or `on_state_change` to observe asynchronous changes. Resume live playback from a gesture. For `render_size`, zero selects the default, `audio.HARDWARE` requests the hardware quantum and positive values count sample frames. Device selection and custom render sizes depend on browser support. A request for `silent=true` fails if the browser cannot confirm silent output.
- Use `audio.offline(channels, frames, rate)` without a gesture. Connect nodes to `ctx.destination()`, schedule sources and call `ctx.render(callback)` once. Graph time is in seconds. A scheduled source can only be started once.
- A true result from an asynchronous request means it was submitted. `render` and `decode` deliver an `audio.Buffer` to the callback, or a zero handle on failure. `decode` takes a snapshot of the input.
- Use `audio.pcm(samples, rate)` for mono or `audio.pcm_stereo(left, right, rate)` for two channels of equal length. Both copy nonempty `f32` slices without an audio context. Check `buffer.valid()` and call `buffer.release()` when done.
- To update a buffer or read it back, use `copy_to_channel` or `copy_from_channel`. Channels and frame offsets start at zero. Each call copies only the samples that fit from the offset to the end of the channel.
- Prefer a worklet for real-time processing. Use `add_module` with a trusted processor URL on localhost or HTTPS. Supply worklet options as JSON. The legacy `on_audio_process` buffers expire on return, and offline rendering can outpace main-thread callbacks.
- Call `post_message` and `on_message` on a worklet node to talk to its processor. On a context, these methods talk to `globalThis.port` in the worklet global scope. Both return false if the browser lacks that port. Messages are strings. Copy received text to retain it beyond the callback.
- Call `attach_stream` on a media stream source or destination to set an audio or video element's `srcObject`. Releasing a destination stops its original audio track. Releasing a source leaves its input tracks alone.
- Release unused nodes and buffers. `request_close` reports completion without discarding handles. `ctx.release()` invalidates the whole graph and cancels pending callback delivery. Keep the context alive until any results you need have arrived.

To process audio on the rendering thread in qq, build a separate `wasm32` module. The [stereo mixer](../bench/web_mixer.qq) exports `prepare` and `mix`. Its [worklet](../bench/web_features.cjs) creates one instance per processor. Call `prepare(frames)` at setup and again if the block size changes. It returns the byte offset of two adjacent `f32` channels. Create both views after the call because it can grow memory. Copy the input channels into those views, call `mix(gain)` and read the result from the left channel. Processing a steady block size needs no new allocations.

Both modules use typed handles. `valid()` means the handle is nonzero. Copies refer to the same resource and remain nonzero after release. Keep resources within their context and check results for unsupported operations. Browser policies, permissions and device capabilities still apply. The [Web Audio specification](https://www.w3.org/TR/webaudio-1.1/) describes the underlying processing model.
