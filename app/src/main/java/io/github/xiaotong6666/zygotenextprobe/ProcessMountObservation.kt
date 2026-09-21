package io.github.xiaotong6666.zygotenextprobe

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

data class ProcessMountObservation(
    val label: String,
    val pid: Int,
    val parentPid: Int,
    val uid: Int,
    val comm: String,
    val namespaceInode: Long,
    val rootPropagation: String,
    val mountTableSummary: String,
    val readable: Boolean,
    val error: String = "",
) {
    companion object {
        fun unreadable(label: String, error: String): ProcessMountObservation {
            return ProcessMountObservation(
                label = label,
                pid = 0,
                parentPid = 0,
                uid = 0,
                comm = "",
                namespaceInode = 0L,
                rootPropagation = "",
                mountTableSummary = "",
                readable = false,
                error = error,
            )
        }

        fun findWebViewChild(): ProcessMountObservation? {
            return try {
                Files.newDirectoryStream(Path.of("/proc")) { Files.isDirectory(it) }.use { entries ->
                    entries.asSequence().mapNotNull { entry ->
                        val pid = entry.fileName.toString().toIntOrNull()
                            ?: return@mapNotNull null
                        val cmdline = readText(entry.resolve("cmdline"))
                        val comm = readText(entry.resolve("comm")).trim()
                        if (cmdline.contains("com.google.android.webview:sandboxed_process") ||
                            comm.contains("sandboxed_process")
                        ) {
                            scan("webview-child", pid)
                        } else {
                            null
                        }
                    }.firstOrNull()
                }
            } catch (e: IOException) {
                null
            }
        }

        fun scan(label: String, pid: Int): ProcessMountObservation {
            val base = Path.of("/proc", pid.toString())
            return try {
                val status = readText(base.resolve("status"))
                val mountInfo = MountInfo.scan(pid.toString())
                val root = mountInfo.firstOrNull { it.point == "/" }
                ProcessMountObservation(
                    label = label,
                    pid = pid,
                    parentPid = statusValue(status, "PPid"),
                    uid = statusValue(status, "Uid"),
                    comm = readText(base.resolve("comm")).trim(),
                    namespaceInode = readNamespace(base.resolve("ns/mnt")),
                    rootPropagation = root?.optional.orEmpty().split(" ")
                        .filter { it.startsWith("shared:") || it.startsWith("master:") }
                        .joinToString(" "),
                    mountTableSummary = summarize(mountInfo),
                    readable = true,
                )
            } catch (e: Exception) {
                val status = readText(base.resolve("status"))
                ProcessMountObservation(
                    label = label,
                    pid = pid,
                    parentPid = statusValue(status, "PPid"),
                    uid = statusValue(status, "Uid"),
                    comm = readText(base.resolve("comm")).trim(),
                    namespaceInode = 0L,
                    rootPropagation = "",
                    mountTableSummary = "",
                    readable = false,
                    error = e.message.orEmpty(),
                )
            }
        }

        private fun summarize(mounts: List<MountInfo>): String {
            if (mounts.isEmpty()) return "count=0"
            val ids = mounts.map { Integer.toUnsignedLong(it.id) }.sorted()
            var gaps = 0
            var largestGap = 0L
            for (index in 1 until ids.size) {
                val delta = ids[index] - ids[index - 1]
                if (delta > 1L) {
                    gaps++
                    largestGap = maxOf(largestGap, delta - 1L)
                }
            }
            val rootId = mounts.firstOrNull { it.point == "/" }
                ?.id
                ?.let(Integer::toUnsignedLong) ?: 0L
            return "count=${mounts.size}; rootId=$rootId; minId=${ids.first()}; " +
                "maxId=${ids.last()}; gaps=$gaps; largestGap=$largestGap"
        }

        private fun readNamespace(path: Path): Long = try {
            val link = Files.readSymbolicLink(path).toString()
            link.substringAfter("[").substringBefore("]").toLong()
        } catch (e: Exception) {
            0L
        }

        private fun statusValue(status: String, field: String): Int {
            return status.lineSequence()
                .firstOrNull { it.startsWith("$field:") }
                ?.substringAfter(':')
                ?.trim()
                ?.split(Regex("\\s+"))
                ?.firstOrNull()
                ?.toIntOrNull() ?: 0
        }

        private fun readText(path: Path): String = try {
            Files.readString(path)
        } catch (e: Exception) {
            ""
        }
    }
}
