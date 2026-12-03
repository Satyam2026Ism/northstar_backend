import Busboy from 'busboy';

/**
 * Parses a multipart/form-data Express request stream with strict single-file size limits.
 */
export function parseMultipartRequest(req, { expectedFileField, maxFileSize, tooLargeMessage }) {
  return new Promise((resolve, reject) => {
    const contentType = req.get('content-type') || '';
    if (!contentType.toLowerCase().includes('multipart/form-data')) {
      const err = new Error('Expected multipart/form-data submission.');
      err.statusCode = 400;
      reject(err);
      return;
    }

    const fields = {};
    let uploadedFile = null;
    let fileTooLarge = false;

    const busboy = Busboy({
      headers: req.headers,
      limits: {
        fileSize: maxFileSize,
        files: 1,
        fields: 30,
      },
    });

    busboy.on('field', (name, value) => {
      fields[name] = typeof value === 'string' ? value.trim() : '';
    });

    busboy.on('file', (fieldName, stream, info) => {
      if (fieldName !== expectedFileField) {
        stream.resume();
        return;
      }

      const chunks = [];
      stream.on('data', (chunk) => chunks.push(chunk));
      stream.on('limit', () => {
        fileTooLarge = true;
      });
      stream.on('end', () => {
        if (!fileTooLarge && info.filename) {
          uploadedFile = {
            filename: info.filename,
            mimeType: info.mimeType || 'application/octet-stream',
            buffer: Buffer.concat(chunks),
          };
        }
      });
    });

    busboy.on('error', (err) => {
      err.statusCode = 400;
      reject(err);
    });

    busboy.on('finish', () => {
      if (fileTooLarge) {
        const err = new Error(tooLargeMessage);
        err.statusCode = 413;
        reject(err);
        return;
      }
      resolve({ fields, file: uploadedFile });
    });

    req.pipe(busboy);
  });
}
