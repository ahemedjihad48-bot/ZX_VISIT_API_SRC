package com.zx.visit.core

import android.content.Context

object NativeShield {
    init {
        System.loadLibrary("zxcore")
    }

    external fun verifyEnvironment(context: Context): Boolean
    external fun resolveChannel(): String
    external fun resolveHkey(): String
    external fun resolveAesKeyB64(): String
    external fun resolveAesIvB64(): String
    external fun verifyAdminPassword(input: String): Boolean

    fun enforce(context: Context) {
        verifyEnvironment(context)
    }
}
