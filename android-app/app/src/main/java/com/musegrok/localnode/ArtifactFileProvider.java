package com.musegrok.localnode;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileNotFoundException;
import java.util.List;
import java.util.Locale;

/**
 * Hardened read-only FileProvider for sharing generated XiaoLing V7 deliverables
 * (.xlsx, .docx, .csv, .pdf, .md, .html) with external Android apps via content:// URIs.
 *
 * Strictly restricts access to canonical subdirectories:
 * - <cacheDir>/artifact_exports
 * - <filesDir>/musegrok/workspace
 * - <filesDir>/musegrok/artifacts
 * - <filesDir>/musegrok/data/artifacts
 * Never exposes musegrok_state.json, vault keys, or daemon logs.
 */
public class ArtifactFileProvider extends ContentProvider {
    public static final String AUTHORITY = "com.musegrok.localnode.fileprovider";

    public static Uri buildUriForExportFile(File exportFile) {
        return new Uri.Builder()
                .scheme("content")
                .authority(AUTHORITY)
                .appendPath("exports")
                .appendPath(exportFile.getName())
                .build();
    }

    public static String guessMimeType(String filename) {
        if (filename == null) return "application/octet-stream";
        String lower = filename.toLowerCase(Locale.US);
        if (lower.endsWith(".xlsx")) {
            return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        }
        if (lower.endsWith(".docx")) {
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        }
        if (lower.endsWith(".pptx")) {
            return "application/vnd.openxmlformats-officedocument.presentationml.presentation";
        }
        if (lower.endsWith(".pdf")) {
            return "application/pdf";
        }
        if (lower.endsWith(".csv")) {
            return "text/csv";
        }
        if (lower.endsWith(".md") || lower.endsWith(".markdown")) {
            return "text/markdown";
        }
        if (lower.endsWith(".html") || lower.endsWith(".htm")) {
            return "text/html";
        }
        if (lower.endsWith(".json")) {
            return "application/json";
        }
        if (lower.endsWith(".txt")) {
            return "text/plain";
        }
        int dot = lower.lastIndexOf('.');
        if (dot >= 0 && dot < lower.length() - 1) {
            String ext = lower.substring(dot + 1);
            String mt = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
            if (mt != null && !mt.isEmpty()) return mt;
        }
        return "application/octet-stream";
    }

    private File resolveSafeFile(Uri uri) throws FileNotFoundException {
        Context ctx = getContext();
        if (ctx == null || uri == null) {
            throw new FileNotFoundException("Invalid provider context or URI");
        }
        List<String> segs = uri.getPathSegments();
        if (segs == null || segs.size() < 2) {
            throw new FileNotFoundException("Malformed artifact URI");
        }
        String bucket = segs.get(0);
        StringBuilder rel = new StringBuilder();
        for (int i = 1; i < segs.size(); i++) {
            String part = segs.get(i);
            if (part == null || part.isEmpty() || ".".equals(part) || "..".equals(part)) {
                throw new SecurityException("Path traversal rejected");
            }
            if (rel.length() > 0) rel.append(File.separatorChar);
            rel.append(part);
        }

        File allowedRoot;
        if ("exports".equals(bucket)) {
            allowedRoot = new File(ctx.getCacheDir(), "artifact_exports");
        } else if ("workspace".equals(bucket)) {
            allowedRoot = new File(new File(ctx.getFilesDir(), "musegrok"), "workspace");
        } else if ("artifacts".equals(bucket)) {
            allowedRoot = new File(new File(ctx.getFilesDir(), "musegrok"), "artifacts");
        } else {
            throw new SecurityException("Unsupported artifact bucket");
        }

        try {
            String rootCanon = allowedRoot.getCanonicalPath();
            File target = new File(allowedRoot, rel.toString()).getCanonicalFile();
            String targetCanon = target.getCanonicalPath();
            if (!targetCanon.startsWith(rootCanon + File.separator)) {
                throw new SecurityException("Canonical path escapes allowed artifact root");
            }
            if (!target.exists() || !target.isFile()) {
                throw new FileNotFoundException("Artifact not found");
            }
            return target;
        } catch (SecurityException se) {
            throw se;
        } catch (FileNotFoundException fnf) {
            throw fnf;
        } catch (Exception e) {
            throw new FileNotFoundException("Unable to resolve artifact file");
        }
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        try {
            File file = resolveSafeFile(uri);
            if (projection == null) {
                projection = new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
            }
            String[] cols = new String[projection.length];
            Object[] values = new Object[projection.length];
            int idx = 0;
            for (String col : projection) {
                if (OpenableColumns.DISPLAY_NAME.equals(col)) {
                    cols[idx] = OpenableColumns.DISPLAY_NAME;
                    values[idx++] = file.getName();
                } else if (OpenableColumns.SIZE.equals(col)) {
                    cols[idx] = OpenableColumns.SIZE;
                    values[idx++] = file.length();
                }
            }
            String[] finalCols = new String[idx];
            Object[] finalVals = new Object[idx];
            System.arraycopy(cols, 0, finalCols, 0, idx);
            System.arraycopy(values, 0, finalVals, 0, idx);
            MatrixCursor cursor = new MatrixCursor(finalCols, 1);
            cursor.addRow(finalVals);
            return cursor;
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public String getType(Uri uri) {
        try {
            File file = resolveSafeFile(uri);
            return guessMimeType(file.getName());
        } catch (Exception e) {
            return "application/octet-stream";
        }
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (mode != null && !"r".equals(mode)) {
            throw new SecurityException("ArtifactFileProvider is strictly read-only");
        }
        File file = resolveSafeFile(uri);
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }
}
