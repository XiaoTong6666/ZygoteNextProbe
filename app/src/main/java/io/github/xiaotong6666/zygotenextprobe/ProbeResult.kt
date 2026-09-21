package io.github.xiaotong6666.zygotenextprobe

import android.os.Process
import android.system.ErrnoException
import android.system.Os
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

data class ProbeResult(
    val pid: Int,
    val parentPid: Int,
    val uid: Int,
    val gid: Int,
    val comm: String,
    val isolated: Boolean,
    val mntNsSelf: Long,
    val mntNsInit: Long,
    val proc1Readable: Boolean,
    val mntNsZygoteNext: Long,
    val zygoteNext: Boolean,
    val selfPropagation: String,
    val zygoteNextProps: String,
    val rootMarkers: String,
    val mountTableSummary: String,
    val pathEvidence: String,
    val artifactEvidence: String,
) {

    fun toLine(): String = listOf(
        pid, parentPid, uid, gid, comm, isolated, mntNsSelf, mntNsInit, proc1Readable,
        mntNsZygoteNext, zygoteNext, selfPropagation, zygoteNextProps, rootMarkers,
        mountTableSummary, pathEvidence, artifactEvidence,
    ).joinToString("\t")

    companion object {

        fun probe(): ProbeResult {
            val zygoteNextPid = findZygoteNext()
            val mounts = MountInfo.scan("self")
            return ProbeResult(
                pid = Process.myPid(),
                parentPid = readStatusInt("PPid"),
                uid = Process.myUid(),
                gid = readStatusInt("Gid"),
                comm = readTrimmedFile("/proc/self/comm"),
                isolated = Process.isIsolated(),
                mntNsSelf = readNs("/proc/self/ns/mnt"),
                mntNsInit = readNs("/proc/1/ns/mnt"),
                proc1Readable = isReadable("/proc/1/comm"),
                mntNsZygoteNext = if (zygoteNextPid > 0) readNs("/proc/$zygoteNextPid/ns/mnt") else 0,
                zygoteNext = zygoteNextPid > 0,
                selfPropagation = propagationOf("/proc/self/mountinfo"),
                zygoteNextProps = readZygoteNextProps(),
                rootMarkers = scanRootMarkers(),
                mountTableSummary = summarizeMountTable(mounts),
                pathEvidence = collectPathEvidence(mounts),
                artifactEvidence = collectArtifactEvidence(mounts),
            )
        }

        fun parse(line: String): ProbeResult {
            val p = line.split('\t', limit = 18)
            return ProbeResult(
                pid = p[0].toInt(),
                parentPid = p[1].toInt(),
                uid = p[2].toInt(),
                gid = p[3].toInt(),
                comm = p[4],
                isolated = p[5].toBoolean(),
                mntNsSelf = p[6].toLong(),
                mntNsInit = p[7].toLong(),
                proc1Readable = p[8].toBoolean(),
                mntNsZygoteNext = p[9].toLong(),
                zygoteNext = p[10].toBoolean(),
                selfPropagation = p[11],
                zygoteNextProps = p[12],
                rootMarkers = p[13],
                mountTableSummary = p[14],
                pathEvidence = p[15],
                artifactEvidence = p[16],
            )
        }

        private fun summarizeMountTable(mounts: List<MountInfo>): String {
            if (mounts.isEmpty()) return "count=0"
            val ids = mounts.map { Integer.toUnsignedLong(it.id) }.sorted()
            var gapCount = 0
            var largestGap = 0L
            var duplicateCount = 0
            var adjacentPairs = 0
            for (index in 1 until ids.size) {
                val delta = ids[index] - ids[index - 1]
                when {
                    delta == 0L -> duplicateCount++
                    delta == 1L -> adjacentPairs++
                    delta > 1L -> {
                        gapCount++
                        largestGap = maxOf(largestGap, delta - 1L)
                    }
                }
            }
            val rootId = mounts.firstOrNull { it.point == "/" }?.id?.let(Integer::toUnsignedLong) ?: 0L
            return "count=${mounts.size}; rootId=$rootId; minId=${ids.first()}; maxId=${ids.last()}; " +
                "gaps=$gapCount; largestGap=$largestGap; duplicates=$duplicateCount; adjacent=$adjacentPairs"
        }

        private fun collectPathEvidence(mounts: List<MountInfo>): String {
            val selinuxContext = sanitizeProcText(readTrimmedFile("/proc/self/attr/current"))
                .ifEmpty { "(unreadable)" }
            val results = buildCandidatePaths(mounts).mapNotNull { target ->
                val visibleMount = findLongestVisibleMount(mounts, target)
                if (visibleMount == null && !Files.exists(Path.of(target))) return@mapNotNull null
                try {
                    val stat = Os.stat(target)
                    buildString {
                        append("path=").append(target)
                        append("; visiblePoint=").append(visibleMount?.point ?: "(none)")
                        if (visibleMount != null) {
                            append("; visibleId=").append(visibleMount.id)
                            append("; visibleRoot=").append(visibleMount.root)
                            append("; visibleSource=").append(visibleMount.source)
                            append("; visibleDev=").append(visibleMount.device)
                        }
                        append("; statDev=").append(stat.st_dev)
                        append("; statIno=").append(stat.st_ino)
                        append("; deviceMismatch=")
                            .append(visibleMount != null && visibleMount.device != stat.st_dev)
                        append("; mountIdMismatch=NA")
                    }
                } catch (e: ErrnoException) {
                    "path=$target; statErr=${e.errno}"
                }
            }
            return if (results.isEmpty()) {
                "selinux=$selinuxContext || path=(missing)"
            } else {
                "selinux=$selinuxContext || ${results.joinToString(" || ")}"
            }
        }

        private fun collectArtifactEvidence(mounts: List<MountInfo>): String {
            return ARTIFACT_TARGETS.map { artifact ->
                val visibleMount = findLongestVisibleMount(mounts, artifact.path)
                val stat = nativeStatx(artifact.path)
                "${artifact.label}:${artifact.path}; mount=" +
                    (visibleMount?.let { "${it.point}#${it.id}@${it.source}" } ?: "none") +
                    "; $stat"
            }.joinToString(" || ")
        }

        private fun readStatusInt(field: String): Int {
            return try {
                Files.readAllLines(Path.of("/proc/self/status"))
                    .firstOrNull { it.startsWith("$field:") }
                    ?.substringAfter(':')
                    ?.trim()
                    ?.split(Regex("\\s+"))
                    ?.firstOrNull()
                    ?.toIntOrNull() ?: 0
            } catch (e: IOException) {
                0
            }
        }

        private fun nativeStatx(path: String): String = try {
            nativeStatxPath(path)
        } catch (e: UnsatisfiedLinkError) {
            "statx=unavailable"
        }

        private fun buildCandidatePaths(mounts: List<MountInfo>): List<String> {
            val candidates = linkedSetOf<String>()
            candidates += STATIC_PATH_TARGETS
            mounts.asSequence()
                .filter { markerLabelsForMount(it).isNotEmpty() }
                .map { it.point }
                .filter { it.startsWith('/') }
                .forEach(candidates::add)
            return candidates.toList()
        }

        private fun markerLabelsForMount(mount: MountInfo): List<String> {
            return markerLabels(
                listOf(
                    mount.point,
                    mount.root,
                    mount.source,
                    mount.type,
                    mount.options,
                    mount.optional,
                    mount.superOptions,
                ).joinToString(" "),
            )
        }

        private fun readTrimmedFile(path: String): String = try {
            Files.readString(Path.of(path)).trim()
        } catch (e: IOException) {
            ""
        }

        private fun sanitizeProcText(text: String): String {
            return text
                .replace("\u0000", "")
                .filter { it == '\n' || it == '\r' || it == '\t' || (it >= ' ' && it != '\uFFFD') }
                .trim()
        }

        private fun findLongestVisibleMount(mounts: List<MountInfo>, target: String): MountInfo? {
            return mounts.asSequence()
                .filter { coversPath(target, it.point) }
                .maxByOrNull { it.point.length }
        }

        private fun coversPath(target: String, mountPoint: String): Boolean {
            if (mountPoint == "/") return target.startsWith('/')
            return target == mountPoint || target.startsWith("$mountPoint/")
        }

        private fun readNs(path: String): Long = try {
            val target = Files.readSymbolicLink(Path.of(path)).toString()
            target.substring(target.indexOf('[') + 1, target.indexOf(']')).toLong()
        } catch (e: IOException) {
            0
        } catch (e: RuntimeException) {
            0
        }

        private fun isReadable(path: String): Boolean = try {
            Files.readString(Path.of(path))
            true
        } catch (e: IOException) {
            false
        }

        private fun findZygoteNext(): Int = try {
            Files.newDirectoryStream(Path.of("/proc")) { Files.isDirectory(it) }.use { stream ->
                for (path in stream) {
                    val name = path.fileName.toString()
                    if (!name.all(Char::isDigit)) continue
                    try {
                        if (Files.readString(Path.of("/proc", name, "comm")).trim().contains("zygote_next")) {
                            return name.toInt()
                        }
                    } catch (ignored: IOException) {
                    }
                }
                0
            }
        } catch (e: IOException) {
            0
        }

        private fun readZygoteNextProps(): String {
            val ready = getProp("zygote.zygote_next.server_ready")
            val start = getProp("persist.zygote.zygote_next.start_on_boot")
            return buildList {
                if (ready.isNotEmpty()) add("server_ready=$ready")
                if (start.isNotEmpty()) add("start_on_boot=$start")
            }.joinToString(", ")
        }

        private fun getProp(name: String): String = try {
            val clazz = Class.forName("android.os.SystemProperties")
            clazz.getMethod("get", String::class.java).invoke(null, name) as String
        } catch (e: Exception) {
            ""
        }

        @JvmStatic
        private external fun nativeStatxPath(path: String): String

        /**
         * Core signal: mount propagation of the root mount as seen by this process.
         * Classic zygote unshares CLONE_NEWNS and remounts / with MS_SLAVE|MS_REC,
         * so app processes see "master:N" (slave of the parent's master group).
         * zygote_next forks without any unshare, producing the "shared:N"
         * global-view signature. The app can read its own /proc/self/mountinfo
         * without any cross-process permission.
         */
        private fun propagationOf(path: String): String = try {
            Files.newBufferedReader(Path.of(path)).use { reader ->
                val rootMount = reader.lineSequence().mapNotNull { line ->
                    try {
                        MountInfo.parseLine(line)
                    } catch (ignored: RuntimeException) {
                        null
                    }
                }.firstOrNull { it.point == "/" } ?: return ""
                rootMount.optional.split(" ")
                    .filter { it.startsWith("shared:") || it.startsWith("master:") }
                    .joinToString(" ")
            }
        } catch (e: IOException) {
            ""
        }

        /**
         * Scan this process's mount view for known root and injection markers.
         * Matching is case-insensitive and the result reports actual mountpoints.
         */
        private fun scanRootMarkers(): String = try {
            Files.newBufferedReader(Path.of("/proc/self/mountinfo")).use { reader ->
                buildList {
                    for (line in reader.lineSequence()) {
                        val labels = markerLabels(line)
                        if (labels.isNotEmpty()) {
                            try {
                                val info = MountInfo.parseLine(line)
                                add(
                                    "${labels.joinToString("+")}: ${info.point} " +
                                        "[${info.type}; root=${info.root}; source=${info.source}]",
                                )
                            } catch (ignored: RuntimeException) {
                            }
                        }
                    }
                }.joinToString(", ")
            }
        } catch (e: IOException) {
            ""
        }

        private fun markerLabels(line: String): List<String> {
            val normalized = line.lowercase()
            return buildList {
                if (containsNamedMarker(normalized, "zn", true)) add("ZN")
                if (normalized.contains("zygisk")) add("Zygisk")
                if (containsNamedMarker(normalized, "sui", true)) add("Sui")
                if (normalized.contains("kernelsu") ||
                    containsNamedMarker(normalized, "ksu", true)
                ) {
                    add("KernelSU")
                }
                if (containsNamedMarker(normalized, "lsp", false)) add("LSP")
                if (normalized.contains("magisk")) add("Magisk")
                if (normalized.contains("/adb/")) add("ADB")
                if (normalized.contains("/debug_ramdisk")) add("debug_ramdisk")
            }
        }

        private fun containsNamedMarker(
            text: String,
            marker: String,
            requireEnd: Boolean,
        ): Boolean {
            var start = text.indexOf(marker)
            while (start >= 0) {
                val end = start + marker.length
                val startBoundary = start == 0 || !text[start - 1].isLetterOrDigit()
                val endBoundary = !requireEnd || end == text.length || !text[end].isLetterOrDigit()
                if (startBoundary && endBoundary) return true
                start = text.indexOf(marker, start + 1)
            }
            return false
        }

        private val STATIC_PATH_TARGETS = listOf(
            "/system/bin",
            "/system/lib64",
            "/vendor/bin",
            "/apex/com.android.art/bin/dex2oat64",
            "/apex/com.android.art/bin/dex2oat",
        )

        private data class ArtifactTarget(val label: String, val path: String)

        private val ARTIFACT_TARGETS = listOf(
            ArtifactTarget("LSPosed", "/data/adb/lspd"),
            ArtifactTarget("LSPosed", "/data/adb/lspd/bin"),
            ArtifactTarget("LSPosed", "/data/adb/lspd/lspd"),
            ArtifactTarget("LSPosed", "/data/adb/lspd/config"),
            ArtifactTarget("LSPosed", "/data/adb/lspd/log"),
            ArtifactTarget("LSPosed", "/data/adb/modules/zygisk_lsposed"),
            ArtifactTarget("LSPosed", "/data/adb/modules/lsposed"),
            ArtifactTarget("LSPosed", "/data/adb/modules/zygisk_lspd"),
            ArtifactTarget("LSPosed", "/data/adb/modules/zygisk_lsposed/zygisk/arm64-v8a.so"),
            ArtifactTarget("LSPosed", "/data/adb/modules/zygisk_lsposed/service.sh"),
            ArtifactTarget("Zygisk", "/data/adb/modules/zygisk_vector"),
            ArtifactTarget("KernelSU", "/data/adb/ksu"),
            ArtifactTarget("Magisk", "/sbin/.magisk"),
            ArtifactTarget("root-module", "/data/adb/modules/meta-overlayfs/mnt"),
            ArtifactTarget("dex2oat", "/apex/com.android.art/bin/dex2oat64"),
            ArtifactTarget("dex2oat", "/apex/com.android.art/bin/dex2oat"),
        )

        init {
            System.loadLibrary("main")
        }
    }
}
