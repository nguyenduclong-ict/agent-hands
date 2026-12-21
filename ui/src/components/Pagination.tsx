import { ChevronLeft, ChevronRight, MoreHorizontal } from "lucide-react";

interface PaginationProps {
  /** Zero-based current page index. */
  page: number;
  /** Rows per page. */
  pageSize: number;
  /** Total number of rows across all pages. */
  total: number;
  /** Called with a zero-based page index when the parent should change page. */
  onPageChange: (page: number) => void;
  /** Called with the new page size; omit to hide the size selector. */
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: number[];
  disabled?: boolean;
}

/** Build a compact page window like: 1 … 4 5 [6] 7 8 … 20 */
function pageWindow(current: number, pageCount: number): (number | "gap")[] {
  if (pageCount <= 7) {
    return Array.from({ length: pageCount }, (_, i) => i);
  }
  const pages = new Set<number>([0, pageCount - 1, current, current - 1, current + 1]);
  if (current <= 2) [1, 2, 3].forEach((p) => pages.add(p));
  if (current >= pageCount - 3) [pageCount - 2, pageCount - 3, pageCount - 4].forEach((p) => pages.add(p));
  const sorted = [...pages].filter((p) => p >= 0 && p < pageCount).sort((a, b) => a - b);
  const result: (number | "gap")[] = [];
  for (let i = 0; i < sorted.length; i += 1) {
    if (i > 0 && sorted[i] - sorted[i - 1] > 1) result.push("gap");
    result.push(sorted[i]);
  }
  return result;
}

export default function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 20, 50, 100],
  disabled = false,
}: PaginationProps) {
  const pageCount = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const start = total === 0 ? 0 : page * pageSize + 1;
  const end = Math.min(total, (page + 1) * pageSize);
  const pages = pageWindow(Math.min(page, pageCount - 1), pageCount);
  const go = (next: number) => {
    const clamped = Math.max(0, Math.min(pageCount - 1, next));
    if (clamped !== page) onPageChange(clamped);
  };

  return (
    <div className="pagination">
      <span className="pagination-summary">
        {total === 0 ? "0 rows" : `${start.toLocaleString()}–${end.toLocaleString()} of ${total.toLocaleString()}`}
      </span>
      {onPageSizeChange ? (
        <label className="pagination-size">
          <span>Rows</span>
          <select
            className="field-select"
            value={pageSize}
            onChange={(event) => onPageSizeChange(Number(event.target.value))}
            disabled={disabled}
          >
            {pageSizeOptions.map((size) => (
              <option key={size} value={size}>{size}</option>
            ))}
          </select>
        </label>
      ) : null}
      <div className="pagination-pages" role="navigation" aria-label="Pagination">
        <button
          type="button"
          className="pagination-step"
          onClick={() => go(page - 1)}
          disabled={disabled || page <= 0}
          aria-label="Previous page"
        >
          <ChevronLeft size={15} />
        </button>
        {pages.map((item, index) =>
          item === "gap" ? (
            <span className="pagination-gap" key={`gap-${index}`} aria-hidden="true"><MoreHorizontal size={14} /></span>
          ) : (
            <button
              type="button"
              key={item}
              className={`pagination-page ${item === page ? "active" : ""}`}
              onClick={() => go(item)}
              disabled={disabled}
              aria-current={item === page ? "page" : undefined}
            >
              {item + 1}
            </button>
          ),
        )}
        <button
          type="button"
          className="pagination-step"
          onClick={() => go(page + 1)}
          disabled={disabled || page >= pageCount - 1}
          aria-label="Next page"
        >
          <ChevronRight size={15} />
        </button>
      </div>
    </div>
  );
}
