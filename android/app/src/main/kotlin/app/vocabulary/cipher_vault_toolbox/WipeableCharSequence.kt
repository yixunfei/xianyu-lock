package app.vocabulary.cipher_vault_toolbox

import java.util.Arrays

internal class WipeableCharSequence private constructor(
    private val characters: CharArray,
    private val start: Int,
    private val end: Int,
) : CharSequence {
    constructor(characters: CharArray) : this(characters, 0, characters.size)

    override val length: Int
        get() = end - start

    override fun get(index: Int): Char {
        require(index in 0 until length)
        return characters[start + index]
    }

    override fun subSequence(startIndex: Int, endIndex: Int): CharSequence {
        require(startIndex in 0..length && endIndex in startIndex..length)
        return WipeableCharSequence(
            characters,
            start + startIndex,
            start + endIndex,
        )
    }

    override fun toString(): String = String(characters, start, length)

    fun clear() {
        Arrays.fill(characters, '\u0000')
    }
}
