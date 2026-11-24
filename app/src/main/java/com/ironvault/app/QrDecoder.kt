package com.ironvault.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.camera.core.ImageProxy
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/** Reads QR codes fully on the device (ZXing). Nothing is uploaded anywhere. */
object QrDecoder {
    private val hints: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
    )

    private fun decode(source: LuminanceSource, thorough: Boolean): String? {
        val reader = QRCodeReader()
        val attempts = mutableListOf<() -> BinaryBitmap>({ BinaryBitmap(HybridBinarizer(source)) })
        if (thorough) {
            attempts.add { BinaryBitmap(GlobalHistogramBinarizer(source)) }
            attempts.add { BinaryBitmap(HybridBinarizer(source.invert())) }
        }
        for (make in attempts) {
            try {
                return reader.decode(make(), hints).text
            } catch (e: ReaderException) {
                // not found with this approach - try the next one
            } finally {
                reader.reset()
            }
        }
        return null
    }

    /** One live camera frame. */
    fun fromImageProxy(proxy: ImageProxy): String? {
        val plane = proxy.planes[0]
        val rowStride = plane.rowStride
        val width = proxy.width
        val height = proxy.height
        val data = ByteArray(rowStride * height)
        val buf = plane.buffer
        buf.rewind()
        buf.get(data, 0, minOf(buf.remaining(), data.size))
        val source = PlanarYUVLuminanceSource(data, rowStride, height, 0, 0, width, height, false)
        return decode(source, false)
    }

    private fun decodeBitmap(bmp: Bitmap): String? {
        val w = bmp.width
        val h = bmp.height
        val pixels = IntArray(w * h)
        bmp.getPixels(pixels, 0, w, 0, 0, w, h)
        return decode(RGBLuminanceSource(w, h, pixels), true)
    }

    private fun loadScaled(ctx: Context, uri: Uri, maxDim: Int): Bitmap? {
        val resolver = ctx.contentResolver
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        while (bounds.outWidth / sample > maxDim || bounds.outHeight / sample > maxDim) sample *= 2
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
    }

    /** A picture (or screenshot) chosen from the gallery. */
    fun fromUri(ctx: Context, uri: Uri): String? {
        val bmp = loadScaled(ctx, uri, 2400) ?: return null
        try {
            val first = decodeBitmap(bmp)
            if (first != null) return first
            val half = Bitmap.createScaledBitmap(
                bmp, maxOf(1, bmp.width / 2), maxOf(1, bmp.height / 2), true
            )
            try {
                return decodeBitmap(half)
            } finally {
                if (half !== bmp) half.recycle()
            }
        } finally {
            bmp.recycle()
        }
    }
}
