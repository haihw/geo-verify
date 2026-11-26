package com.geoverify.sdk.internal.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class InstallIdStoreTest {

    @get:Rule val temp = TemporaryFolder()

    private fun store(dir: File) = FileInstallIdStore({ dir }, Dispatchers.IO)

    @Test
    fun generatesOncePersistsAndReuses() = runBlocking {
        val dir = File(temp.root, "geoverify")
        val first = store(dir).installId()
        assertTrue(FileInstallIdStore.isValid(first))
        assertEquals(first, File(dir, FileInstallIdStore.FILE_NAME).readText())
        assertEquals("same process", first, store(dir).installId())
        assertEquals("new store instance reads the file", first, FileInstallIdStore({ dir }, Dispatchers.IO).installId())
    }

    @Test
    fun replacesACorruptFile() = runBlocking {
        val dir = temp.newFolder("geoverify")
        File(dir, FileInstallIdStore.FILE_NAME).writeText("not-a-uuid")
        val id = store(dir).installId()
        assertTrue(FileInstallIdStore.isValid(id))
        assertEquals(id, File(dir, FileInstallIdStore.FILE_NAME).readText())
    }

    @Test
    fun unwritableStorageStillYieldsAStableIdForTheProcess() = runBlocking {
        val blocker = temp.newFile("blocker") // a file where the directory should be
        val s = FileInstallIdStore({ File(blocker, "geoverify") }, Dispatchers.IO)
        val id = s.installId()
        assertTrue(FileInstallIdStore.isValid(id))
        assertEquals(id, s.installId())
    }

    @Test
    fun differentInstallsGetDifferentIds() = runBlocking {
        assertNotEquals(store(temp.newFolder("a")).installId(), store(temp.newFolder("b")).installId())
    }
}
